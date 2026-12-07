#!/usr/bin/env python3
"""PocketOps server: stdlib HTTP/TLS monitor and service-restart panel."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
import hashlib
import hmac
import json
import os
import re
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG_PATH = os.environ.get("POCKETOPS_CONFIG", "/etc/pocketops/config.json")
DB_PATH = os.environ.get("POCKETOPS_DB", "/var/lib/pocketops/pocketops.db")
SSH_KEY = "/var/lib/pocketops/.ssh/id_ed25519"
KNOWN_HOSTS = "/var/lib/pocketops/.ssh/known_hosts"

FREE_MAX_NODES = 3
FREE_MAX_HTTP_CHECKS = 3
MAX_POST_BYTES = 65536

DB_LOCK = threading.Lock()
AUTH_FAILS = {}
AUTH_LOCK = threading.Lock()
AUTH_WINDOW_SEC = 300
AUTH_MAX_FAILS = 5
AUTH_BAN_SEC = 900

SVC_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _is_rate_limited(ip):
    if not ip or ip in ("127.0.0.1", "::1"):
        return False
    now = int(time.time())
    with AUTH_LOCK:
        entry = AUTH_FAILS.get(ip)
        if not entry:
            return False
        _, banned_until = entry
        if now < banned_until:
            return True
        if banned_until and now >= banned_until:
            AUTH_FAILS.pop(ip, None)
        return False


def _record_auth_fail(ip, path):
    print(f"AUTH_FAIL from {ip} path={path}", file=sys.stderr, flush=True)
    if not ip or ip in ("127.0.0.1", "::1"):
        return
    now = int(time.time())
    with AUTH_LOCK:
        times, banned_until = AUTH_FAILS.get(ip, ([], 0))
        times = [t for t in times if now - t <= AUTH_WINDOW_SEC]
        times.append(now)
        if len(times) >= AUTH_MAX_FAILS:
            banned_until = now + AUTH_BAN_SEC
        AUTH_FAILS[ip] = (times, banned_until)


def load_config():
    with open(CONFIG_PATH, "r") as f:
        return json.load(f)


def effective_scope(cfg):
    edition = str(cfg.get("edition", "free")).lower()
    nodes = list(cfg.get("nodes") or [])
    http_checks = list(cfg.get("http_checks") or [])
    nodes_truncated = False
    http_truncated = False
    if edition == "free":
        if len(nodes) > FREE_MAX_NODES:
            nodes = nodes[:FREE_MAX_NODES]
            nodes_truncated = True
        if len(http_checks) > FREE_MAX_HTTP_CHECKS:
            http_checks = http_checks[:FREE_MAX_HTTP_CHECKS]
            http_truncated = True
    return {
        "edition": edition,
        "nodes": nodes,
        "http_checks": http_checks,
        "nodes_truncated": nodes_truncated,
        "http_truncated": http_truncated,
        "max_nodes": FREE_MAX_NODES if edition == "free" else None,
        "max_http_checks": FREE_MAX_HTTP_CHECKS if edition == "free" else None,
    }


def init_db():
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """CREATE TABLE IF NOT EXISTS samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                node TEXT NOT NULL,
                ok INTEGER NOT NULL,
                load1 REAL,
                mem_pct REAL,
                disk_pct REAL,
                data_json TEXT
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_samples_node_ts ON samples(node, ts)")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS http_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                url TEXT NOT NULL,
                ok INTEGER NOT NULL,
                status_code INTEGER,
                latency_ms REAL,
                ssl_days_left INTEGER,
                error TEXT
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_http_url_ts ON http_samples(url, ts)")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS alerts_state (
                key TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                changed_at INTEGER NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            )"""
        )
        conn.commit()
        conn.close()


def send_telegram(cfg, text):
    tg = cfg.get("telegram") or {}
    if not tg.get("enabled") or not tg.get("bot_token") or not tg.get("chat_id"):
        return False
    url = f"https://api.telegram.org/bot{tg['bot_token']}/sendMessage"
    payload = json.dumps({
        "chat_id": tg["chat_id"],
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except Exception:
        return False


def poll_node(node_cfg):
    ts = int(time.time())
    if node_cfg.get("local"):
        cmd = ["/usr/local/bin/pocketops-probe"]
    else:
        cmd = [
            "ssh",
            "-T",
            "-i", SSH_KEY,
            "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=15",
            f"root@{node_cfg['ip']}",
        ]
    attempts = 1 if node_cfg.get("local") else 2
    last_err = ""
    for attempt in range(attempts):
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=25)
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout.strip())
                return node_cfg["id"], ts, True, data
            last_err = res.stderr.strip() or f"exit {res.returncode}"
        except Exception as exc:
            last_err = str(exc)
        if attempt + 1 < attempts:
            time.sleep(2)
    return node_cfg["id"], ts, False, {"error": last_err}


def check_http_endpoint(chk):
    name = str(chk.get("name", chk.get("url", "HTTP")))
    url = str(chk.get("url", "")).strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {
            "name": name, "url": url, "ok": False, "status_code": None,
            "latency_ms": None, "ssl_days_left": None, "error": "invalid URL",
        }

    ok = False
    status_code = None
    latency_ms = None
    err = ""
    t0 = time.monotonic()
    req = urllib.request.Request(url, headers={"User-Agent": "PocketOps/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            status_code = resp.status
            ok = 200 <= status_code < 400
            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        err = f"HTTP {exc.code}"
    except Exception as exc:
        err = str(exc)

    ssl_days_left = None
    if parsed.scheme == "https":
        port = parsed.port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((parsed.hostname, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ss:
                    cert = ss.getpeercert()
                    not_after = cert.get("notAfter")
                    if not_after:
                        exp_ts = ssl.cert_time_to_seconds(not_after)
                        ssl_days_left = int((exp_ts - time.time()) // 86400)
        except Exception as exc:
            if not err:
                err = f"TLS: {exc}"

    return {
        "name": name,
        "url": url,
        "ok": ok,
        "status_code": status_code,
        "latency_ms": latency_ms,
        "ssl_days_left": ssl_days_left,
        "error": err,
    }


def run_node_cmd(cfg, node_id, remote_cmd):
    scope = effective_scope(cfg)
    node = next((n for n in scope["nodes"] if n["id"] == node_id), None)
    if not node:
        return {"ok": False, "error": f"node {node_id} not found"}
    target_ip = "127.0.0.1" if node.get("local") else node["ip"]
    cmd = [
        "ssh",
        "-T",
        "-i", SSH_KEY,
        "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        f"root@{target_ip}",
        remote_cmd,
    ]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=25)
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout.strip())
        return {"ok": False, "error": res.stderr.strip() or f"exit {res.returncode}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def evaluate_alerts(cfg, scope, node_results, http_results):
    now = int(time.time())
    transitions = []
    checks = []

    for node_cfg in scope["nodes"]:
        nid = node_cfg["id"]
        label = node_cfg["name"]
        ok, data = node_results.get(nid, (False, {}))
        checks.append((f"node:{nid}", ok, f"Server {label} ({node_cfg['ip']}) is unreachable", f"Server {label} ({node_cfg['ip']}) is back online"))
        if not ok:
            continue
        services = data.get("services", {})
        for svc in node_cfg.get("watched_services", []):
            svc_ok = services.get(svc) == "active"
            checks.append((
                f"svc:{nid}:{svc}",
                svc_ok,
                f"Service <b>{svc}</b> on {label} is {services.get(svc, 'missing')}",
                f"Service <b>{svc}</b> on {label} recovered",
            ))
        mem_pct = data.get("mem", {}).get("pct", 0)
        checks.append((f"mem:{nid}", mem_pct < 92.0, f"High RAM on {label}: {mem_pct}%", f"RAM normal on {label}: {mem_pct}%"))
        disk_pct = data.get("disk", {}).get("pct", 0)
        checks.append((f"disk:{nid}", disk_pct < 88.0, f"Low disk space on {label}: {disk_pct}% used", f"Disk space normal on {label}: {disk_pct}%"))

    for h in http_results:
        u = h["url"]
        label = h["name"]
        checks.append((
            f"http:{u}",
            bool(h["ok"]),
            f"Endpoint <b>{label}</b> ({u}) down: {h.get('error') or h.get('status_code')}",
            f"Endpoint <b>{label}</b> ({u}) recovered ({h.get('status_code')}, {h.get('latency_ms')} ms)",
        ))
        if h.get("ssl_days_left") is not None:
            days = h["ssl_days_left"]
            checks.append((
                f"ssl:{u}",
                days > 14,
                f"SSL cert for <b>{label}</b> ({u}) expires in {days} days!",
                f"SSL cert for <b>{label}</b> ({u}) renewed ({days} days left)",
            ))

    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        for key, is_ok, fail_msg, rec_msg in checks:
            row = conn.execute("SELECT status FROM alerts_state WHERE key=?", (key,)).fetchone()
            old_status = row[0] if row else "ok"
            streak_row = conn.execute("SELECT v FROM meta WHERE k=?", (f"streak:{key}",)).fetchone()
            streak = int(streak_row[0]) if streak_row else 0

            if is_ok:
                conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, '0')", (f"streak:{key}",))
                if old_status == "fail":
                    conn.execute("INSERT OR REPLACE INTO alerts_state(key, status, changed_at) VALUES(?,?,?)", (key, "ok", now))
                    transitions.append(("RECOVERED", rec_msg))
                elif row is None:
                    conn.execute("INSERT INTO alerts_state(key, status, changed_at) VALUES(?,?,?)", (key, "ok", now))
            else:
                streak += 1
                conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)", (f"streak:{key}", str(streak)))
                if streak >= 3 and old_status != "fail":
                    conn.execute("INSERT OR REPLACE INTO alerts_state(key, status, changed_at) VALUES(?,?,?)", (key, "fail", now))
                    transitions.append(("ALERT", fail_msg))
                elif row is None:
                    conn.execute("INSERT INTO alerts_state(key, status, changed_at) VALUES(?,?,?)", (key, "ok", now))
        conn.commit()
        conn.close()

    for kind, msg in transitions:
        prefix = "🚨 <b>ALERT</b>" if kind == "ALERT" else "✅ <b>RECOVERED</b>"
        send_telegram(cfg, f"{prefix}\n{msg}")


def maybe_send_daily_summary(cfg, scope, node_results, http_results):
    tg = cfg.get("telegram") or {}
    if not tg.get("enabled"):
        return
    now_dt = datetime.now(timezone.utc)
    target_hour = int(tg.get("daily_summary_hour_utc", 6))
    if now_dt.hour != target_hour:
        return
    today = now_dt.strftime("%Y-%m-%d")
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        row = conn.execute("SELECT v FROM meta WHERE k='last_summary_date'").fetchone()
        if row and row[0] == today:
            conn.close()
            return
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('last_summary_date', ?)", (today,))
        conn.commit()
        conn.close()

    lines = [f"📊 <b>PocketOps Daily Summary ({today} UTC)</b>", ""]
    for node_cfg in scope["nodes"]:
        ok, data = node_results.get(node_cfg["id"], (False, {}))
        if not ok:
            lines.append(f"🔴 <b>{node_cfg['name']}</b> ({node_cfg['ip']}): OFFLINE")
            continue
        mem = data.get("mem", {}).get("pct", 0)
        disk = data.get("disk", {}).get("pct", 0)
        load1 = data.get("load", [0])[0]
        upd = (data.get("updates") or {}).get("pending", 0)
        reb = " ⚠️reboot" if data.get("reboot_required") else ""
        lines.append(f"🟢 <b>{node_cfg['name']}</b>: load {load1} | RAM {mem}% | Disk {disk}% | upd {upd}{reb}")
    if http_results:
        lines.append("")
        for h in http_results:
            ssl_txt = f", SSL {h['ssl_days_left']}d" if h.get("ssl_days_left") is not None else ""
            lines.append(f"{'🟢' if h['ok'] else '🔴'} {h['name']}: {h.get('status_code') or 'ERR'} ({h.get('latency_ms') or '—'} ms{ssl_txt})")
    send_telegram(cfg, "\n".join(lines))


def collector_loop():
    while True:
        try:
            cfg = load_config()
            scope = effective_scope(cfg)
            nodes = scope["nodes"]
            http_checks = scope["http_checks"]
            node_results = {}
            http_results = []

            if nodes:
                with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
                    for nid, ts, ok, data in pool.map(poll_node, nodes):
                        node_results[nid] = (ok, data)

            if http_checks:
                with ThreadPoolExecutor(max_workers=len(http_checks)) as pool:
                    http_results = list(pool.map(check_http_endpoint, http_checks))

            now = int(time.time())
            cutoff = now - int(cfg.get("retention_days", 3)) * 86400
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH)
                for nid, (ok, data) in node_results.items():
                    load1 = data.get("load", [None])[0] if ok else None
                    mem_pct = data.get("mem", {}).get("pct") if ok else None
                    disk_pct = data.get("disk", {}).get("pct") if ok else None
                    conn.execute(
                        "INSERT INTO samples(ts, node, ok, load1, mem_pct, disk_pct, data_json) VALUES(?,?,?,?,?,?,?)",
                        (now, nid, 1 if ok else 0, load1, mem_pct, disk_pct, json.dumps(data)),
                    )
                for h in http_results:
                    conn.execute(
                        "INSERT INTO http_samples(ts, url, ok, status_code, latency_ms, ssl_days_left, error) VALUES(?,?,?,?,?,?,?)",
                        (now, h["url"], 1 if h["ok"] else 0, h["status_code"], h["latency_ms"], h["ssl_days_left"], h["error"]),
                    )
                conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
                conn.execute("DELETE FROM http_samples WHERE ts < ?", (cutoff,))
                conn.commit()
                conn.close()

            evaluate_alerts(cfg, scope, node_results, http_results)
            maybe_send_daily_summary(cfg, scope, node_results, http_results)
        except Exception:
            pass
        time.sleep(int(load_config().get("poll_interval_sec", 60)))


def get_api_status():
    cfg = load_config()
    scope = effective_scope(cfg)
    now = int(time.time())
    since = now - int(cfg.get("retention_days", 3)) * 86400
    nodes_out = []
    http_out = []
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        for n in scope["nodes"]:
            nid = n["id"]
            latest = conn.execute(
                "SELECT ts, ok, data_json FROM samples WHERE node=? ORDER BY ts DESC LIMIT 1",
                (nid,),
            ).fetchone()
            hist_rows = conn.execute(
                "SELECT ts, ok, load1, mem_pct FROM samples WHERE node=? AND ts>=? ORDER BY ts ASC",
                (nid, since),
            ).fetchall()
            step = max(1, len(hist_rows) // 180)
            history = [{"ts": r[0], "ok": r[1], "load1": r[2], "mem_pct": r[3]} for r in hist_rows[::step]]
            latest_data = json.loads(latest[2]) if latest and latest[2] else {}
            nodes_out.append({
                "id": nid,
                "name": n["name"],
                "ip": n["ip"],
                "role": n["role"],
                "ts": latest[0] if latest else None,
                "ok": bool(latest[1]) if latest else False,
                "data": latest_data,
                "history": history,
            })

        for chk in scope["http_checks"]:
            url = chk.get("url", "")
            latest = conn.execute(
                "SELECT ts, ok, status_code, latency_ms, ssl_days_left, error FROM http_samples WHERE url=? ORDER BY ts DESC LIMIT 1",
                (url,),
            ).fetchone()
            http_out.append({
                "name": chk.get("name", url),
                "url": url,
                "ts": latest[0] if latest else None,
                "ok": bool(latest[1]) if latest else False,
                "status_code": latest[2] if latest else None,
                "latency_ms": latest[3] if latest else None,
                "ssl_days_left": latest[4] if latest else None,
                "error": latest[5] if latest else "",
            })
        conn.close()

    return {
        "generated_at": now,
        "edition": scope["edition"],
        "max_nodes": scope["max_nodes"],
        "max_http_checks": scope["max_http_checks"],
        "nodes_truncated": scope["nodes_truncated"],
        "http_truncated": scope["http_truncated"],
        "retention_days": cfg.get("retention_days", 3),
        "telegram_enabled": bool((cfg.get("telegram") or {}).get("enabled")),
        "nodes": nodes_out,
        "http_checks": http_out,
    }


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PocketOps — VPS Monitor &amp; Control</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
  :root { --bg:#0b1020; --card:#121931; --border:#1f2a4d; --text:#e6ecff; --muted:#8fa0c9; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); padding:20px; }
  .wrap { max-width:1280px; margin:0 auto; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; margin-bottom:20px; }
  h1 { margin:0; font-size:20px; font-weight:600; display:flex; align-items:center; gap:8px; }
  .meta { font-size:13px; color:var(--muted); display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  .pill { display:inline-flex; align-items:center; gap:6px; padding:3px 10px; border-radius:999px; font-size:12px; font-weight:500; background:#182344; border:1px solid var(--border); }
  .dot { width:8px; height:8px; border-radius:50%; display:inline-block; }
  .ok { background:var(--ok); } .warn { background:var(--warn); } .bad { background:var(--bad); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(310px,1fr)); gap:16px; margin-bottom:18px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
  .card h2 { margin:0 0 4px 0; font-size:16px; display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .sub { font-size:12px; color:var(--muted); margin-bottom:12px; }
  .stats { display:grid; grid-template-columns:repeat(3,1fr); gap:8px; margin-bottom:12px; }
  .stat { background:#0d1428; border-radius:8px; padding:8px 10px; }
  .stat .k { font-size:11px; color:var(--muted); }
  .stat .v { font-size:15px; font-weight:600; margin-top:2px; }
  .svcs { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }
  .svc { display:inline-flex; align-items:center; gap:6px; font-size:11px; padding:3px 8px; border-radius:6px; background:#0d1428; border:1px solid var(--border); }
  .svc.active { border-color:rgba(34,197,94,.4); color:#86efac; }
  .svc.down { border-color:rgba(239,68,68,.5); color:#fca5a5; }
  .mini-btn { background:transparent; border:1px solid var(--border); color:var(--text); border-radius:5px; padding:1px 6px; font-size:11px; cursor:pointer; }
  .mini-btn:hover { border-color:var(--accent); color:var(--accent); }
  .channels { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }
  .chan { background:#0d1428; border:1px solid var(--border); border-radius:10px; padding:12px; }
  .chan .title { font-size:12px; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .chan .val { font-size:17px; font-weight:600; margin:4px 0; }
  svg.spark { width:100%; height:44px; display:block; }
  .btn { background:#182344; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:5px 12px; cursor:pointer; font-size:12px; }
  .btn:hover { border-color:var(--accent); }
  .btn:disabled { opacity:.5; cursor:wait; }
  .switch-bar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:10px; padding-top:10px; border-top:1px solid var(--border); }
  .docker-row { display:flex; justify-content:space-between; align-items:center; gap:8px; background:#0d1428; border:1px solid var(--border); border-radius:8px; padding:6px 10px; margin-top:6px; font-size:12px; }
  footer { margin-top:20px; text-align:center; font-size:12px; color:var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>PocketOps <span class="pill" id="editionBadge">v0.1.0 · MIT</span></h1>
      <div class="sub" id="subtitle">Loading...</div>
    </div>
    <div class="meta">
      <span class="pill" id="tgBadge">Telegram: —</span>
      <span class="pill" id="retBadge">Retention: 3d</span>
      <button class="btn" id="btnLang" onclick="toggleLang()">EN</button>
      <button class="btn" id="btnRefresh" onclick="loadData()">Refresh</button>
      <button class="btn" id="btnLogout" style="display:none;" onclick="logoutWeb()">Logout</button>
    </div>
  </header>

  <div class="card" id="loginBox" style="display:none;max-width:420px;margin:24px auto;">
    <h2 id="loginTitle">Backup Web Login (2FA)</h2>
    <div class="sub" id="loginSub">Enter password and 6-digit TOTP authenticator code</div>
    <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px;">
      <input id="loginPass" type="password" autocomplete="current-password" placeholder="Password" style="background:#0d1428;border:1px solid var(--border);color:var(--text);border-radius:8px;padding:8px 10px;font-size:13px;">
      <input id="loginTotp" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="2FA TOTP code (6 digits)" style="background:#0d1428;border:1px solid var(--border);color:var(--text);border-radius:8px;padding:8px 10px;font-size:13px;" onkeydown="if(event.key==='Enter')doWebLogin()">
      <button class="btn" id="btnLogin" onclick="doWebLogin()">Sign in</button>
      <div class="sub" id="loginMsg" style="margin:0;color:#fca5a5;"></div>
    </div>
  </div>

  <div id="dashMain">
    <div class="card" id="httpCard" style="margin-bottom:18px;display:none;">
      <h2><span id="httpHeading">HTTP &amp; SSL Monitors</span><span class="pill" id="httpCount">—</span></h2>
      <div class="sub" id="httpSub">Endpoint status, response latency and TLS certificate expiration</div>
      <div class="channels" id="httpGrid"></div>
    </div>

    <div class="grid" id="nodesGrid"></div>
  </div>

  <footer id="footerNote">PocketOps · MIT License</footer>
</div>

<script>
const I18N = {
  en: {
    loading: "Loading...", updated: "Updated:", retention: "Retention:", d: "d",
    refresh: "Refresh", logout: "Logout", authReq: "Authentication required",
    rateLim: "Too many attempts — wait a moment",
    tgDenied: "Access denied: open from your authorized Telegram account",
    loginTitle: "Backup Web Login (2FA)", loginSub: "Enter password and 6-digit TOTP authenticator code",
    passPh: "Password", totpPh: "2FA TOTP code (6 digits)", signIn: "Sign in", netErr: "Network error",
    httpHeading: "HTTP & SSL Monitors", httpSub: "Endpoint status, response latency and TLS certificate expiration",
    sslLeft: "SSL:", daysLeft: "d left", noSsl: "HTTP only",
    updating: "upgrading...", updatesPend: "updates:", upToDate: "up to date", rebootReq: "reboot required",
    upgrade: "Upgrade", reboot: "Reboot", containers: "Docker containers", noData: "Collecting history...",
    confirmRestartSvc: "Restart service", confirmRestartDocker: "Restart container",
    confirmUpgrade: "Run apt upgrade on", confirmReboot: "Reboot server",
    rebootSent: "Reboot command sent to", loadErr: "Failed to load telemetry",
    on: "on", off: "off", tg: "Telegram:",
    footer: "PocketOps · MIT License"
  },
  ru: {
    loading: "Загрузка...", updated: "Обновлено:", retention: "Хранение:", d: "дн.",
    refresh: "Обновить", logout: "Выйти", authReq: "Требуется авторизация",
    rateLim: "Слишком много попыток — подождите",
    tgDenied: "Доступ ограничен: откройте через авторизованный Telegram-аккаунт",
    loginTitle: "Резервный вход (2FA)", loginSub: "Доступ по паролю и 6-значному TOTP-коду",
    passPh: "Пароль", totpPh: "Код 2FA (6 цифр)", signIn: "Войти", netErr: "Ошибка сети",
    httpHeading: "Мониторинг сайтов и SSL", httpSub: "HTTP-доступность, задержка ответа и срок действия TLS-сертификатов",
    sslLeft: "SSL:", daysLeft: "дн.", noSsl: "без TLS",
    updating: "обновляется...", updatesPend: "обновлений:", upToDate: "обновлений нет", rebootReq: "нужен reboot",
    upgrade: "Обновить", reboot: "Перезагрузить", containers: "Docker-контейнеры", noData: "Сбор истории...",
    confirmRestartSvc: "Перезапустить службу", confirmRestartDocker: "Перезапустить контейнер",
    confirmUpgrade: "Запустить apt upgrade на", confirmReboot: "Перезагрузить сервер",
    rebootSent: "Сервер отправлен в перезагрузку:", loadErr: "Ошибка загрузки данных",
    on: "вкл", off: "выкл", tg: "Telegram:",
    footer: "PocketOps · лицензия MIT"
  }
};
let LANG = localStorage.getItem("pocketops_lang") || ((navigator.language || "").toLowerCase().startsWith("ru") ? "ru" : "en");
function t(k){ return (I18N[LANG] && I18N[LANG][k]) || I18N.en[k] || k; }
function applyLang(){
  document.getElementById("btnLang").textContent = LANG.toUpperCase();
  document.getElementById("btnRefresh").textContent = t("refresh");
  document.getElementById("btnLogout").textContent = t("logout");
  document.getElementById("loginTitle").textContent = t("loginTitle");
  document.getElementById("loginSub").textContent = t("loginSub");
  document.getElementById("loginPass").placeholder = t("passPh");
  document.getElementById("loginTotp").placeholder = t("totpPh");
  document.getElementById("btnLogin").textContent = t("signIn");
  document.getElementById("httpHeading").textContent = t("httpHeading");
  document.getElementById("httpSub").textContent = t("httpSub");
  document.getElementById("footerNote").textContent = t("footer");
}
function toggleLang(){
  LANG = LANG === "en" ? "ru" : "en";
  localStorage.setItem("pocketops_lang", LANG);
  applyLang();
  loadData();
}
function esc(v){
  return String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
}
function fmtUptime(s){
  if(!s) return "—";
  const d=Math.floor(s/86400), h=Math.floor((s%86400)/3600), m=Math.floor((s%3600)/60);
  return (d?d+"d ":"")+h+"h "+m+"m";
}
function sparkline(vals, color="#38bdf8"){
  const clean=vals.filter(v=>v!==null&&v!==undefined);
  if(clean.length<2) return `<div class="sub">${esc(t("noData"))}</div>`;
  const min=Math.min(...clean), max=Math.max(...clean), span=(max-min)||1;
  const w=300, h=44;
  const pts=clean.map((v,i)=>{
    const x=(i/(clean.length-1))*w;
    const y=h-4-((v-min)/span)*(h-8);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline fill="none" stroke="${color}" stroke-width="2" points="${pts}"/></svg>`;
}
function getHeaders(){
  const tg = window.Telegram && window.Telegram.WebApp;
  const initData = (tg && tg.initData) ? tg.initData : "";
  return initData ? {"X-Telegram-Init-Data": initData} : {};
}
async function loadData(){
  applyLang();
  try{
    const tg = window.Telegram && window.Telegram.WebApp;
    if(tg){ tg.ready(); tg.expand(); }
    const initData = (tg && tg.initData) ? tg.initData : "";
    const r=await fetch("/api/status", { headers: initData ? {"X-Telegram-Init-Data": initData} : {} });
    if(r.status===403||r.status===401||r.status===429){
      document.getElementById("dashMain").style.display="none";
      if(!initData){
        document.getElementById("loginBox").style.display="block";
        document.getElementById("subtitle").textContent = r.status===429 ? t("rateLim") : t("authReq");
      } else {
        document.getElementById("subtitle").textContent = t("tgDenied");
      }
      return;
    }
    document.getElementById("loginBox").style.display="none";
    document.getElementById("dashMain").style.display="block";
    document.getElementById("btnLogout").style.display = initData ? "none" : "inline-block";
    const j=await r.json();
    document.getElementById("subtitle").textContent = t("updated")+" "+new Date(j.generated_at*1000).toLocaleString();
    document.getElementById("retBadge").textContent = t("retention")+" "+j.retention_days+t("d");
    document.getElementById("tgBadge").innerHTML = `<span class="dot ${j.telegram_enabled?'ok':'warn'}"></span>${esc(t("tg"))} ${esc(j.telegram_enabled?t("on"):t("off"))}`;
    document.getElementById("editionBadge").textContent = (j.edition === "pro") ? "Pro" : "v0.1.0 · MIT";

    const httpCard = document.getElementById("httpCard");
    const httpList = j.http_checks || [];
    if(httpList.length){
      httpCard.style.display="block";
      const okCnt = httpList.filter(h=>h.ok).length;
      document.getElementById("httpCount").innerHTML=`<span class="dot ${okCnt===httpList.length?'ok':'bad'}"></span>${okCnt}/${httpList.length} OK`;
      document.getElementById("httpGrid").innerHTML=httpList.map(h=>{
        let sslBadge = `<span class="sub" style="margin:0;">${esc(t("noSsl"))}</span>`;
        if(h.ssl_days_left !== null && h.ssl_days_left !== undefined){
          const col = h.ssl_days_left <= 3 ? "#fca5a5" : (h.ssl_days_left <= 14 ? "#fbbf24" : "#86efac");
          sslBadge = `<span style="font-size:12px;color:${col};">${esc(t("sslLeft"))} ${Number(h.ssl_days_left)}${esc(t("daysLeft"))}</span>`;
        }
        return `<div class="chan">
          <div class="title" title="${esc(h.url)}">${esc(h.name)} · ${esc(h.url)}</div>
          <div class="val"><span class="dot ${h.ok?'ok':'bad'}"></span> ${h.ok?`${esc(h.status_code)} (${esc(h.latency_ms)} ms)`:esc(h.error||h.status_code||'ERR')}</div>
          <div>${sslBadge}</div>
        </div>`;
      }).join("");
    } else {
      httpCard.style.display="none";
    }

    window.__nodes = j.nodes;
    document.getElementById("nodesGrid").innerHTML=j.nodes.map((n,nidx)=>{
      const d=n.data||{};
      const mem=d.mem||{}, disk=d.disk||{}, f2b=d.fail2ban||{}, upd=d.updates||{};
      const allowed=new Set(d.allowed_restart_services||[]);
      const pending=Number(upd.pending||0);
      const updBadge=upd.upgrading
        ? `· <span style="color:#38bdf8;">⏳ ${esc(t("updating"))}</span>`
        : (pending>0 ? `· <span style="color:#fbbf24;">${esc(t("updatesPend"))} ${pending}</span>` : `· <span style="color:#86efac;">${esc(t("upToDate"))}</span>`);
      const svcs=Object.entries(d.services||{}).map(([k,v])=>{
        const rbtn = allowed.has(k) ? `<button class="mini-btn" title="Restart" onclick="restartSvc(${nidx}, '${esc(k)}')">↻</button>` : "";
        return `<span class="svc ${v==='active'?'active':'down'}">${esc(k)}: ${esc(v)}${rbtn}</span>`;
      }).join("");
      const ctrs = (d.containers || []).map(c=>`
        <div class="docker-row">
          <span><span class="dot ${c.state==='running'?'ok':'bad'}"></span> <b>${esc(c.name)}</b> <span style="color:var(--muted);">(${esc(c.state)})</span></span>
          <button class="mini-btn" onclick="restartDocker(${nidx}, '${esc(c.name)}')">↻</button>
        </div>`).join("");
      return `<div class="card">
        <h2><span>${esc(n.name)}</span><span class="pill"><span class="dot ${n.ok?'ok':'bad'}"></span>${n.ok?'ONLINE':'OFFLINE'}</span></h2>
        <div class="sub">${esc(n.ip)} · ${esc(n.role)} · up ${esc(fmtUptime(d.uptime_sec))}</div>
        <div class="stats">
          <div class="stat"><div class="k">Load (1m)</div><div class="v">${esc(d.load?d.load[0]:'—')}</div></div>
          <div class="stat"><div class="k">RAM</div><div class="v">${mem.pct!==undefined?esc(mem.pct)+'%':'—'}</div></div>
          <div class="stat"><div class="k">Disk</div><div class="v">${disk.pct!==undefined?esc(disk.pct)+'%':'—'}</div></div>
        </div>
        <div class="svcs">${svcs}</div>
        ${ctrs ? `<div style="margin:8px 0;"><div class="sub" style="margin-bottom:4px;">${esc(t("containers"))}</div>${ctrs}</div>` : ""}
        <div class="sub">fail2ban: ${esc(f2b.total_banned??0)} ${updBadge} ${d.reboot_required?`· <span style="color:#fca5a5;">⚠️ ${esc(t("rebootReq"))}</span>`:''}</div>
        ${sparkline(n.history.map(x=>x.mem_pct), "#38bdf8")}
        <div class="switch-bar">
          <button class="btn" ${upd.upgrading?'disabled':''} onclick="upgradeNode(${nidx})">${upd.upgrading?'⏳ ...':(pending>0?`${esc(t("upgrade"))} (${pending})`:esc(t("upgrade")))}</button>
          <button class="btn" style="border-color:rgba(245,158,11,.45);color:#fcd34d;" onclick="rebootNode(${nidx})">${esc(t("reboot"))}</button>
        </div>
      </div>`;
    }).join("");
  }catch(e){
    document.getElementById("subtitle").textContent=t("loadErr");
  }
}
async function doWebLogin(){
  const msg=document.getElementById("loginMsg");
  msg.textContent="";
  const password=document.getElementById("loginPass").value;
  const totp=document.getElementById("loginTotp").value.trim();
  try{
    const r=await fetch("/api/login", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({password, totp})
    });
    const j=await r.json();
    if(r.ok && j.ok){
      document.getElementById("loginPass").value="";
      document.getElementById("loginTotp").value="";
      await loadData();
    } else {
      msg.textContent=j.error || ("Error ("+r.status+")");
    }
  }catch(e){
    msg.textContent=t("netErr");
  }
}
async function logoutWeb(){
  await fetch("/api/logout", {method:"POST"});
  await loadData();
}
async function restartSvc(idx, svc){
  const n=(window.__nodes||[])[idx];
  if(!n || !confirm(`${t("confirmRestartSvc")} ${svc} @ ${n.name}?`)) return;
  const r=await fetch("/api/service/restart", {
    method:"POST", headers:{"Content-Type":"application/json", ...getHeaders()},
    body:JSON.stringify({node:n.id, service:svc})
  });
  const j=await r.json();
  if(!j.ok) alert("Error: "+(j.error||r.status));
  else await loadData();
}
async function restartDocker(idx, cname){
  const n=(window.__nodes||[])[idx];
  if(!n || !confirm(`${t("confirmRestartDocker")} ${cname} @ ${n.name}?`)) return;
  const r=await fetch("/api/docker/restart", {
    method:"POST", headers:{"Content-Type":"application/json", ...getHeaders()},
    body:JSON.stringify({node:n.id, container:cname})
  });
  const j=await r.json();
  if(!j.ok) alert("Error: "+(j.error||r.status));
  else await loadData();
}
async function upgradeNode(idx){
  const n=(window.__nodes||[])[idx];
  if(!n || !confirm(`${t("confirmUpgrade")} ${n.name}?`)) return;
  const r=await fetch("/api/node/upgrade", {
    method:"POST", headers:{"Content-Type":"application/json", ...getHeaders()},
    body:JSON.stringify({node:n.id})
  });
  const j=await r.json();
  if(!j.ok) alert("Error: "+(j.error||r.status));
  else setTimeout(loadData, 1500);
}
async function rebootNode(idx){
  const n=(window.__nodes||[])[idx];
  if(!n || !confirm(`${t("confirmReboot")} ${n.name}?`)) return;
  const r=await fetch("/api/node/reboot", {
    method:"POST", headers:{"Content-Type":"application/json", ...getHeaders()},
    body:JSON.stringify({node:n.id})
  });
  const j=await r.json();
  if(!j.ok) alert("Error: "+(j.error||r.status));
  else alert(`${t("rebootSent")} ${n.name}`);
}
loadData();
setInterval(loadData, 30000);
</script>
</body>
</html>
"""


def verify_tg_init_data(init_data, bot_token, allowed_user_id):
    if not init_data or not bot_token or not allowed_user_id:
        return False
    try:
        pairs = dict(urllib.parse.parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash", "")
        if not received_hash:
            return False
        auth_date = int(pairs.get("auth_date", "0"))
        if abs(int(time.time()) - auth_date) > 86400:
            return False
        data_check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
        secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
        calc_hash = hmac.new(secret_key, data_check.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calc_hash, received_hash):
            return False
        user_obj = json.loads(pairs.get("user", "{}"))
        return str(user_obj.get("id", "")) == str(allowed_user_id)
    except Exception:
        return False


def verify_totp(secret_b32, code):
    if not secret_b32 or not code:
        return False
    code = re.sub(r"\s+", "", str(code))
    if not re.fullmatch(r"\d{6}", code):
        return False
    try:
        padded = secret_b32.strip().upper() + "=" * ((8 - len(secret_b32.strip()) % 8) % 8)
        key = base64.b32decode(padded, casefold=True)
    except Exception:
        return False
    now_step = int(time.time()) // 30
    for offset in (-1, 0, 1):
        msg = struct.pack(">Q", now_step + offset)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        pos = digest[-1] & 0x0F
        val = (struct.unpack(">I", digest[pos:pos + 4])[0] & 0x7FFFFFFF) % 1000000
        if hmac.compare_digest(f"{val:06d}", code):
            return True
    return False


def make_session_cookie(session_secret, ttl_sec):
    exp = int(time.time()) + int(ttl_sec)
    sig = hmac.new(session_secret.encode("utf-8"), str(exp).encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_session_cookie(cookie_header, session_secret):
    if not cookie_header or not session_secret:
        return False
    for part in cookie_header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == "pocketops_session" and "." in v:
            exp_str, _, sig = v.partition(".")
            if not exp_str.isdigit():
                return False
            if int(exp_str) < int(time.time()):
                return False
            expected = hmac.new(session_secret.encode("utf-8"), exp_str.encode("utf-8"), hashlib.sha256).hexdigest()
            return hmac.compare_digest(sig, expected)
    return False


class SecureThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 64
    daemon_threads = True
    allow_reuse_address = True
    ssl_ctx = None

    def get_request(self):
        conn, addr = self.socket.accept()
        conn.settimeout(10)
        return conn, addr

    def process_request_thread(self, request, client_address):
        sock = request
        try:
            if self.ssl_ctx is not None:
                sock = self.ssl_ctx.wrap_socket(request, server_side=True)
                sock.settimeout(15)
            self.finish_request(sock, client_address)
        except (ssl.SSLError, socket.timeout, OSError):
            pass
        except Exception:
            self.handle_error(sock, client_address)
        finally:
            try:
                self.shutdown_request(sock)
            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "pocketops"

    def log_message(self, format, *args):
        return

    def _client_ip(self):
        return self.client_address[0] if self.client_address else ""

    def _is_localhost(self):
        return self._client_ip() in ("127.0.0.1", "::1")

    def _is_authorized(self):
        cfg = load_config()
        tg = cfg.get("telegram") or {}
        init_data = self.headers.get("X-Telegram-Init-Data", "")
        if init_data and verify_tg_init_data(init_data, tg.get("bot_token", ""), tg.get("chat_id", "")):
            return True

        web_cfg = cfg.get("web_auth") or {}
        if web_cfg.get("enabled") and verify_session_cookie(self.headers.get("Cookie", ""), web_cfg.get("session_secret", "")):
            return True

        auth_cfg = cfg.get("basic_auth") or {}
        header = self.headers.get("Authorization", "")
        if self._is_localhost() and auth_cfg.get("enabled") and header.startswith("Basic "):
            try:
                decoded = base64.b64decode(header[6:].strip()).decode("utf-8")
                user, _, pwd = decoded.partition(":")
                if hmac.compare_digest(user, auth_cfg.get("user", "")) and hmac.compare_digest(pwd, auth_cfg.get("password", "")):
                    return True
            except Exception:
                pass
        return False

    def _send_security_headers(self, is_sensitive=False):
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if is_sensitive:
            self.send_header("Cache-Control", "no-store")

    def _send_json(self, code, obj, extra_headers=None, is_sensitive=True):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(is_sensitive=is_sensitive)
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _refresh_node_sample(self, cfg, nid):
        scope = effective_scope(cfg)
        node = next((n for n in scope["nodes"] if n["id"] == nid), None)
        if not node:
            return
        _, ts, ok, data = poll_node(node)
        if ok:
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH)
                conn.execute(
                    "INSERT INTO samples(ts, node, ok, load1, mem_pct, disk_pct, data_json) VALUES(?,?,?,?,?,?,?)",
                    (ts, nid, 1, data.get("load", [None])[0], data.get("mem", {}).get("pct"), data.get("disk", {}).get("pct"), json.dumps(data)),
                )
                conn.commit()
                conn.close()

    def do_POST(self):
        ip = self._client_ip()
        if _is_rate_limited(ip):
            return self._send_json(429, {"ok": False, "error": "Too many attempts"})

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._send_json(400, {"ok": False, "error": "bad length"})
        if length < 0 or length > MAX_POST_BYTES:
            return self._send_json(413, {"ok": False, "error": "payload too large"})

        try:
            req_data = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        except Exception:
            return self._send_json(400, {"ok": False, "error": "bad json"})

        if self.path == "/api/login":
            cfg = load_config()
            web_cfg = cfg.get("web_auth") or {}
            if not web_cfg.get("enabled"):
                _record_auth_fail(ip, self.path)
                return self._send_json(403, {"ok": False, "error": "Web auth disabled"})
            pwd = str(req_data.get("password", ""))
            totp = str(req_data.get("totp", ""))
            ok_pwd = hmac.compare_digest(pwd, str(web_cfg.get("password", "")))
            ok_totp = verify_totp(web_cfg.get("totp_secret", ""), totp)
            if not (ok_pwd and ok_totp):
                _record_auth_fail(ip, self.path)
                return self._send_json(403, {"ok": False, "error": "Invalid password or 2FA code"})
            ttl = int(web_cfg.get("session_ttl_sec", 28800))
            cookie_val = make_session_cookie(web_cfg.get("session_secret", ""), ttl)
            cookie = f"pocketops_session={cookie_val}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={ttl}"
            return self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])

        if self.path == "/api/logout":
            cookie = "pocketops_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
            return self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])

        if not self._is_authorized():
            _record_auth_fail(ip, self.path)
            return self._send_json(403, {"ok": False, "error": "Forbidden"})

        cfg = load_config()
        scope = effective_scope(cfg)
        valid_ids = {n["id"] for n in scope["nodes"]}

        if self.path == "/api/service/restart":
            nid = str(req_data.get("node", ""))
            svc = str(req_data.get("service", ""))
            if nid not in valid_ids or not SVC_NAME_RE.match(svc):
                return self._send_json(400, {"ok": False, "error": "invalid node or service"})
            res = run_node_cmd(cfg, nid, f"restart-svc {svc}")
            if res.get("ok"):
                self._refresh_node_sample(cfg, nid)
            return self._send_json(200 if res.get("ok") else 400, res)

        if self.path == "/api/docker/restart":
            nid = str(req_data.get("node", ""))
            cname = str(req_data.get("container", ""))
            if nid not in valid_ids or not DOCKER_NAME_RE.match(cname):
                return self._send_json(400, {"ok": False, "error": "invalid node or container"})
            res = run_node_cmd(cfg, nid, f"restart-docker {cname}")
            if res.get("ok"):
                self._refresh_node_sample(cfg, nid)
            return self._send_json(200 if res.get("ok") else 400, res)

        if self.path == "/api/node/upgrade":
            nid = str(req_data.get("node", ""))
            if nid not in valid_ids:
                return self._send_json(400, {"ok": False, "error": "invalid node"})
            res = run_node_cmd(cfg, nid, "apt-upgrade")
            return self._send_json(200 if res.get("ok") else 500, res)

        if self.path == "/api/node/reboot":
            nid = str(req_data.get("node", ""))
            if nid not in valid_ids:
                return self._send_json(400, {"ok": False, "error": "invalid node"})
            res = run_node_cmd(cfg, nid, "reboot-node")
            return self._send_json(200 if res.get("ok") else 500, res)

        return self._send_json(404, {"ok": False, "error": "not found"})

    def do_GET(self):
        if self.path == "/api/status":
            ip = self._client_ip()
            if _is_rate_limited(ip):
                return self._send_json(429, {"ok": False, "error": "Too many requests"})
            if not self._is_authorized():
                if self.headers.get("Authorization") or self.headers.get("X-Telegram-Init-Data"):
                    _record_auth_fail(ip, self.path)
                return self._send_json(403, {"ok": False, "error": "Forbidden"})
            return self._send_json(200, get_api_status())

        if self.path == "/" or self.path.startswith("/?"):
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers(is_sensitive=False)
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self._send_security_headers(is_sensitive=False)
        self.end_headers()


def main():
    init_db()
    cfg = load_config()
    t = threading.Thread(target=collector_loop, daemon=True)
    t.start()
    host = cfg.get("listen_host", "127.0.0.1")
    port = int(cfg.get("listen_port", 9443))
    srv = SecureThreadingHTTPServer((host, port), Handler)
    tls_cfg = cfg.get("tls") or {}
    if tls_cfg.get("enabled"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=tls_cfg["cert"], keyfile=tls_cfg["key"])
        srv.ssl_ctx = ctx
    srv.serve_forever()


if __name__ == "__main__":
    main()
