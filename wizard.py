#!/usr/bin/env python3
"""Interactive setup wizard and secret generator for PocketOps."""

import argparse
import base64
import ipaddress
import json
import os
import re
import secrets
import string
import subprocess
import sys
import urllib.parse

import yaml

TAG_RE = re.compile(r"^[a-z][a-z0-9-]{0,19}$")
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")
SVC_LIST_RE = re.compile(r"^[A-Za-z0-9_.@,-]+$")


def gen_password(length=24):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def gen_totp_secret():
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def ask(prompt, default=None, validator=None, required=True):
    while True:
        suffix = f" [{default}]" if default not in (None, "") else ""
        val = input(f"{prompt}{suffix}: ").strip()
        if not val and default is not None:
            val = str(default)
        if not val and required:
            print("  ! This field is required.")
            continue
        if validator and val:
            ok, msg = validator(val)
            if not ok:
                print(f"  ! {msg}")
                continue
        return val


def ask_bool(prompt, default=True):
    hint = "Y/n" if default else "y/N"
    while True:
        val = input(f"{prompt} [{hint}]: ").strip().lower()
        if not val:
            return default
        if val in ("y", "yes"):
            return True
        if val in ("n", "no"):
            return False
        print("  ! Please enter y or n.")


def validate_ip(v):
    try:
        ipaddress.ip_address(v)
        return True, ""
    except ValueError:
        return False, "Enter a valid IPv4/IPv6 address."


def validate_domain(v):
    if DOMAIN_RE.match(v):
        return True, ""
    return False, "Enter a valid domain name (e.g., ops.example.com)."


def validate_port(v):
    if v.isdigit() and 1 <= int(v) <= 65535:
        return True, ""
    return False, "Port must be between 1 and 65535."


def validate_tag(v):
    if TAG_RE.match(v):
        return True, ""
    return False, "Use 1-20 lowercase letters, digits, or hyphens (e.g., app-1, db-1)."


def validate_url(v):
    p = urllib.parse.urlparse(v)
    if p.scheme in ("http", "https") and p.hostname:
        return True, ""
    return False, "Enter a valid http:// or https:// URL."


def check_ssh_node(user, ip, port, key_path):
    cmd = [
        "ssh",
        "-i", os.path.expanduser(key_path),
        "-p", str(port),
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-o", "StrictHostKeyChecking=accept-new",
        f"{user}@{ip}",
        "echo SSH_OK",
    ]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return res.returncode == 0, res.stderr.strip()


def ensure_probe_ssh_key(secrets_dir):
    os.makedirs(secrets_dir, mode=0o700, exist_ok=True)
    os.chmod(secrets_dir, 0o700)
    priv_path = os.path.join(secrets_dir, "pocketops_ed25519")
    pub_path = priv_path + ".pub"
    if not (os.path.exists(priv_path) and os.path.exists(pub_path)):
        for p in (priv_path, pub_path):
            if os.path.exists(p):
                os.unlink(p)
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "pocketops-probe", "-f", priv_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True,
        )
    os.chmod(priv_path, 0o600)
    os.chmod(pub_path, 0o644)
    with open(pub_path, "r") as f:
        return priv_path, f.read().strip()


def interactive_collect():
    print("\n=== PocketOps Setup Wizard ===\n")
    print("1) SSH access to your Linux servers")
    ssh_user = ask("SSH username", default="root")
    ssh_port = int(ask("SSH port", default="22", validator=validate_port))
    ssh_key = ask("Path to private SSH key", default="~/.ssh/id_ed25519")
    if not os.path.exists(os.path.expanduser(ssh_key)):
        print(f"  ! Note: {os.path.expanduser(ssh_key)} does not exist locally yet.")

    print("\n2) Managed Linux servers (up to 3 servers by default)")
    while True:
        raw_cnt = ask("How many servers do you want to monitor?", default="2")
        if raw_cnt.isdigit() and 1 <= int(raw_cnt) <= 20:
            srv_count = int(raw_cnt)
            if srv_count > 3:
                print("  ! Note: The default configuration monitors the first 3 servers.")
            break
        print("  ! Enter a number from 1 to 20.")

    nodes = []
    used_tags = set()
    used_ips = set()
    default_tags = ["app-1", "db-1", "edge-1"]
    for idx in range(srv_count):
        print(f"\n--- Server #{idx + 1} of {srv_count} ---")
        def_tag = default_tags[idx] if idx < len(default_tags) else f"node-{idx + 1}"
        while True:
            tag = ask("Short ID/tag", default=def_tag, validator=validate_tag)
            if tag in used_tags:
                print("  ! Tag already used.")
                continue
            used_tags.add(tag)
            break
        name = ask("Display name", default=tag.upper())
        while True:
            ip = ask("Public IP address", validator=validate_ip)
            if ip in used_ips:
                print("  ! IP already used for another node.")
                continue
            used_ips.add(ip)
            break
        role = ask("Role description", default="Application Server")
        svcs_raw = ask("Systemd services to watch (comma-separated)", default="nginx,docker,fail2ban")
        watched = [s.strip() for s in svcs_raw.split(",") if s.strip() and SVC_LIST_RE.match(s.strip())]
        restartable = [s for s in watched if s not in ("ssh", "sshd", "fail2ban", "pocketops")]
        docker_mon = ask_bool("Monitor & allow restarting Docker containers on this node?", default=True)
        nodes.append({
            "id": tag,
            "name": name,
            "ip": ip,
            "role": role,
            "watched_services": watched,
            "allowed_restart_services": restartable,
            "docker_monitor": docker_mon,
        })

    print("\n3) PocketOps Dashboard, HTTPS & 2FA")
    node_ids = [n["id"] for n in nodes]
    print(f"  Nodes: {', '.join(node_ids)}")
    while True:
        host_id = ask("Which node should host PocketOps?", default=node_ids[0])
        if host_id in node_ids:
            break
        print("  ! Pick one of the node IDs above.")
    domain = ask("HTTPS domain for PocketOps (DNS A-record must point to that node)", validator=validate_domain)
    le_email = ask("Email for Let's Encrypt TLS certificate", default=f"admin@{domain.split('.', 1)[1]}")
    port = int(ask("HTTPS port", default="9443", validator=validate_port))
    retention = int(ask("History retention (days)", default="3"))

    print("\n4) HTTP & SSL certificate checks (up to 3 endpoints)")
    http_checks = []
    if ask_bool("Add HTTP/HTTPS endpoints to monitor?", default=True):
        while len(http_checks) < 10:
            url = ask("  Endpoint URL (Enter to finish)", default="", required=False, validator=validate_url)
            if not url:
                break
            label = ask("  Friendly name", default=urllib.parse.urlparse(url).hostname)
            http_checks.append({"name": label, "url": url})
            if len(http_checks) >= 3:
                print("  ! Reached default limit of 3 HTTP checks.")
                break

    print("\n5) Telegram Bot & Mini App (optional)")
    tg_enabled = ask_bool("Enable Telegram alerts & Mini App auth?", default=True)
    tg_token = ""
    tg_chat = ""
    if tg_enabled:
        tg_token = ask("  Telegram Bot Token (from @BotFather)")
        tg_chat = ask("  Your numeric Telegram User ID (from @userinfobot)")

    return {
        "ssh": {"user": ssh_user, "port": ssh_port, "key_file": ssh_key},
        "nodes": nodes,
        "http_checks": http_checks,
        "pocketops": {
            "host_node_id": host_id,
            "domain": domain,
            "letsencrypt_email": le_email,
            "port": port,
            "retention_days": retention,
            "telegram_enabled": tg_enabled,
            "telegram_bot_token": tg_token,
            "telegram_chat_id": tg_chat,
        },
    }


def generate_configs(spec, out_dir, skip_ssh_check=False):
    ssh_cfg = spec["ssh"]
    nodes = spec["nodes"]
    http_checks = spec.get("http_checks") or []
    po_cfg = spec["pocketops"]

    if not skip_ssh_check:
        print("\n==> Checking SSH connectivity...")
        for n in nodes:
            ok, err = check_ssh_node(ssh_cfg["user"], n["ip"], ssh_cfg["port"], ssh_cfg["key_file"])
            if ok:
                print(f"  [OK] {n['id']} ({n['ip']})")
            else:
                print(f"  [FAIL] {n['id']} ({n['ip']}): {err}")
                if not ask_bool("  Continue anyway?", default=False):
                    sys.exit(1)

    secrets_dir = os.path.join(out_dir, ".secrets")
    priv_path, pub_key = ensure_probe_ssh_key(secrets_dir)

    host_id = po_cfg["host_node_id"]
    host_node = next(n for n in nodes if n["id"] == host_id)

    nodes_hosts = {}
    for n in nodes:
        nodes_hosts[n["id"]] = {
            "ansible_host": n["ip"],
            "node_id": n["id"],
            "node_name": n["name"],
            "node_role": n["role"],
            "watched_services": n.get("watched_services", ["nginx", "fail2ban"]),
            "allowed_restart_services": n.get("allowed_restart_services", ["nginx"]),
            "docker_monitor": bool(n.get("docker_monitor", True)),
        }

    inventory = {
        "all": {
            "vars": {
                "ansible_user": ssh_cfg["user"],
                "ansible_port": int(ssh_cfg["port"]),
                "ansible_ssh_private_key_file": ssh_cfg["key_file"],
                "pocketops_edition": "free",
                "pocketops_domain": po_cfg["domain"],
                "pocketops_port": int(po_cfg.get("port", 9443)),
                "letsencrypt_email": po_cfg["letsencrypt_email"],
                "pocketops_retention_days": int(po_cfg.get("retention_days", 3)),
                "pocketops_poll_interval_sec": 60,
                "telegram_enabled": bool(po_cfg.get("telegram_enabled", False)),
                "pocketops_host_ip": host_node["ip"],
                "http_checks": http_checks,
            },
            "children": {
                "nodes": {"hosts": nodes_hosts},
                "pocketops_host": {
                    "hosts": {
                        host_id: {
                            "ansible_host": host_node["ip"],
                            "node_id": host_id,
                        }
                    }
                },
            },
        }
    }

    web_password = gen_password(24)
    totp_secret = gen_totp_secret()
    secrets_data = {
        "pocketops_basic_auth_user": "admin",
        "pocketops_basic_auth_password": gen_password(20),
        "pocketops_web_password": web_password,
        "pocketops_totp_secret": totp_secret,
        "pocketops_session_secret": secrets.token_hex(32),
        "telegram_bot_token": po_cfg.get("telegram_bot_token", ""),
        "telegram_chat_id": str(po_cfg.get("telegram_chat_id", "")),
        "pocketops_ssh_privkey_path": os.path.abspath(priv_path),
        "pocketops_ssh_pubkey": pub_key,
    }

    inv_path = os.path.join(out_dir, "inventory.yml")
    sec_dir = os.path.join(out_dir, "ansible", "group_vars", "all")
    os.makedirs(sec_dir, exist_ok=True)
    sec_path = os.path.join(sec_dir, "secrets.yml")

    with open(inv_path, "w") as f:
        yaml.safe_dump(inventory, f, allow_unicode=True, sort_keys=False, indent=2)
    with open(sec_path, "w") as f:
        yaml.safe_dump(secrets_data, f, allow_unicode=True, sort_keys=False, indent=2)
    os.chmod(sec_path, 0o600)

    print(f"\n==> Generated files:\n  - {inv_path}\n  - {sec_path} (chmod 600)\n  - {priv_path}")
    print("\n==> Save these 2FA backup login credentials in your password manager:")
    print(f"  URL:         https://{po_cfg['domain']}:{po_cfg.get('port', 9443)}/")
    print(f"  Password:    {web_password}")
    print(f"  TOTP Secret: {totp_secret}")
    print(f"  otpauth URI: otpauth://totp/PocketOps:admin?secret={totp_secret}&issuer=PocketOps\n")


def main():
    parser = argparse.ArgumentParser(description="PocketOps setup wizard")
    parser.add_argument("--from-json", help="Non-interactive JSON spec file")
    parser.add_argument("--output-dir", default=".", help="Output directory")
    parser.add_argument("--skip-ssh-check", action="store_true", help="Skip live SSH check")
    args = parser.parse_args()

    if args.from_json:
        with open(args.from_json, "r") as f:
            spec = json.load(f)
        generate_configs(spec, args.output_dir, skip_ssh_check=True)
    else:
        spec = interactive_collect()
        generate_configs(spec, args.output_dir, skip_ssh_check=args.skip_ssh_check)


if __name__ == "__main__":
    main()
