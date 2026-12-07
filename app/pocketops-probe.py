#!/usr/bin/env python3
"""Linux node probe and allowlisted restart handler for PocketOps."""

import json
import os
import re
import shutil
import socket
import subprocess
import time

PROBE_CFG_PATH = os.environ.get("POCKETOPS_PROBE_CONFIG", "/etc/pocketops-probe.json")
FORBIDDEN_RESTART_SERVICES = frozenset({
    "ssh", "ssh.service", "sshd", "sshd.service", "pocketops", "pocketops.service"
})
SVC_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
DEFAULT_CANDIDATE_SERVICES = [
    "nginx",
    "caddy",
    "apache2",
    "postgresql",
    "mysql",
    "mariadb",
    "redis-server",
    "docker",
    "fail2ban",
    "ssh",
    "sshd",
    "cron",
]


def run(cmd, timeout=5):
    try:
        res = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout
        )
        return res.returncode, res.stdout.strip()
    except Exception:
        return 1, ""


def load_probe_config():
    try:
        with open(PROBE_CFG_PATH, "r") as f:
            return json.load(f)
    except Exception:
        return {}


def get_mem():
    info = {}
    with open("/proc/meminfo", "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                info[parts[0].rstrip(":")] = int(parts[1])
    total = info.get("MemTotal", 0) / 1024.0
    avail = info.get("MemAvailable", 0) / 1024.0
    used = max(0.0, total - avail)
    swap_total = info.get("SwapTotal", 0) / 1024.0
    swap_free = info.get("SwapFree", 0) / 1024.0
    return {
        "total_mb": round(total, 1),
        "used_mb": round(used, 1),
        "pct": round((used / total * 100.0) if total else 0.0, 1),
        "swap_total_mb": round(swap_total, 1),
        "swap_used_mb": round(max(0.0, swap_total - swap_free), 1),
    }


def get_disk():
    st = os.statvfs("/")
    total = (st.f_blocks * st.f_frsize) / (1024 ** 3)
    free = (st.f_bavail * st.f_frsize) / (1024 ** 3)
    used = max(0.0, total - free)
    return {
        "total_gb": round(total, 2),
        "used_gb": round(used, 2),
        "pct": round((used / total * 100.0) if total else 0.0, 1),
    }


def get_services(probe_cfg=None):
    cfg = probe_cfg if probe_cfg is not None else load_probe_config()
    watched = cfg.get("watched_services") or []
    candidates = []
    for s in list(watched) + DEFAULT_CANDIDATE_SERVICES:
        if s and SVC_NAME_RE.match(s) and s not in candidates:
            candidates.append(s)
    out = {}
    for svc in candidates:
        rc, unit_check = run(["systemctl", "list-unit-files", f"{svc}.service", "--no-legend"])
        if rc == 0 and unit_check:
            _, state = run(["systemctl", "is-active", svc])
            out[svc] = state or "unknown"
        elif svc in watched:
            _, state = run(["systemctl", "is-active", svc])
            out[svc] = state or "missing"
    return out


def get_fail2ban():
    rc, out = run(["fail2ban-client", "status", "sshd"])
    if rc != 0:
        return None
    curr = re.search(r"Currently banned:\s+(\d+)", out)
    tot = re.search(r"Total banned:\s+(\d+)", out)
    return {
        "currently_banned": int(curr.group(1)) if curr else 0,
        "total_banned": int(tot.group(1)) if tot else 0,
    }


def get_containers(probe_cfg=None):
    cfg = probe_cfg if probe_cfg is not None else load_probe_config()
    if cfg.get("docker_monitor") is False or not shutil.which("docker"):
        return []
    rc, out = run(
        ["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}"],
        timeout=6,
    )
    if rc != 0 or not out:
        return []
    items = []
    for line in out.splitlines():
        cols = line.split("\t")
        if len(cols) >= 4:
            items.append({
                "name": cols[0],
                "image": cols[1],
                "state": cols[2],
                "status": cols[3],
            })
    return items


def get_updates_info():
    lock_file = "/run/pocketops-upgrade.lock"
    upgrading = os.path.exists(lock_file)
    cache_file = "/run/pocketops_updates_cache.json"
    now = int(time.time())
    if os.path.exists(cache_file):
        try:
            with open(cache_file, "r") as f:
                c = json.load(f)
            if now - c.get("ts", 0) < 1800:
                return {"pending": c.get("pending", 0), "upgrading": upgrading}
        except Exception:
            pass
    pending = 0
    rc, out = run(["apt-get", "-s", "upgrade"], timeout=10)
    if rc == 0 and out:
        m = re.search(r"(\d+)\s+upgraded,\s+\d+\s+newly installed", out)
        if m:
            pending = int(m.group(1))
    try:
        with open(cache_file, "w") as f:
            json.dump({"ts": now, "pending": pending}, f)
    except Exception:
        pass
    return {"pending": pending, "upgrading": upgrading}


def is_service_restart_allowed(svc, probe_cfg, detected_services=None):
    if not svc or not SVC_NAME_RE.match(svc) or svc in FORBIDDEN_RESTART_SERVICES:
        return False
    allowed = probe_cfg.get("allowed_restart_services")
    if isinstance(allowed, list) and len(allowed) > 0:
        return svc in allowed
    if detected_services is not None:
        return svc in detected_services
    return svc in get_services(probe_cfg)


def handle_ssh_command():
    orig = os.environ.get("SSH_ORIGINAL_COMMAND", "").strip()
    if not orig:
        return False
    parts = orig.split()
    probe_cfg = load_probe_config()

    if len(parts) == 2 and parts[0] == "restart-svc":
        svc = parts[1]
        if not is_service_restart_allowed(svc, probe_cfg):
            print(json.dumps({"ok": False, "error": "service restart not allowed"}))
            return True
        try:
            subprocess.run(["systemctl", "restart", svc], timeout=20, check=True)
            _, state = run(["systemctl", "is-active", svc])
            print(json.dumps({"ok": True, "service": svc, "state": state}))
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}))
        return True

    if len(parts) == 2 and parts[0] == "restart-docker":
        cname = parts[1]
        if not DOCKER_NAME_RE.match(cname) or not shutil.which("docker"):
            print(json.dumps({"ok": False, "error": "invalid container name"}))
            return True
        rc, names_out = run(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=6)
        known = set(names_out.splitlines()) if rc == 0 and names_out else set()
        if cname not in known:
            print(json.dumps({"ok": False, "error": "unknown container"}))
            return True
        try:
            subprocess.run(["docker", "restart", cname], timeout=25, check=True)
            _, st = run(["docker", "inspect", "-f", "{{.State.Status}}", cname], timeout=5)
            print(json.dumps({"ok": True, "container": cname, "state": st}))
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}))
        return True

    if orig == "apt-upgrade":
        lock_file = "/run/pocketops-upgrade.lock"
        if os.path.exists(lock_file):
            print(json.dumps({"ok": True, "already_running": True}))
            return True
        script = (
            "trap 'rm -f /run/pocketops-upgrade.lock' EXIT; "
            "touch /run/pocketops-upgrade.lock && "
            "export DEBIAN_FRONTEND=noninteractive && "
            "apt-get update -qq && "
            "apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade && "
            "rm -f /run/pocketops_updates_cache.json"
        )
        subprocess.Popen(
            ["nohup", "bash", "-c", script],
            stdout=open("/var/log/pocketops-upgrade.log", "w"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        print(json.dumps({"ok": True, "started": True}))
        return True

    if orig == "reboot-node":
        subprocess.Popen(
            ["bash", "-c", "sleep 2 && systemctl reboot"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        print(json.dumps({"ok": True, "rebooting": True}))
        return True

    print(json.dumps({"ok": False, "error": "forbidden command"}))
    return True


def main():
    if handle_ssh_command():
        return
    probe_cfg = load_probe_config()
    with open("/proc/uptime", "r") as f:
        uptime_sec = int(float(f.read().split()[0]))
    load1, load5, load15 = os.getloadavg()
    services = get_services(probe_cfg)
    data = {
        "ts": int(time.time()),
        "hostname": socket.getfqdn(),
        "uptime_sec": uptime_sec,
        "cpu_count": os.cpu_count() or 1,
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "mem": get_mem(),
        "disk": get_disk(),
        "reboot_required": os.path.exists("/var/run/reboot-required"),
        "updates": get_updates_info(),
        "services": services,
        "allowed_restart_services": [
            s for s in services.keys()
            if is_service_restart_allowed(s, probe_cfg, services)
        ],
        "containers": get_containers(probe_cfg),
        "fail2ban": get_fail2ban(),
    }
    print(json.dumps(data))


if __name__ == "__main__":
    main()
