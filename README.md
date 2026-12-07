# PocketOps

[English](README.md) · [Русский](README.ru.md)

A small self-hosted monitor and restart panel for 1–3 Linux VPSes, written in stdlib Python 3 + SQLite and deployed with Ansible. It uses ~30 MB RAM, does not require Grafana, Prometheus, or persistent node agents, and runs inside a **Telegram Mini App** — with a regular HTTPS web fallback protected by **offline 2FA TOTP** when Telegram isn't handy.

```mermaid
flowchart LR
    Phone["Telegram Mini App (or Browser + 2FA TOTP)"] -->|"HTTPS :9443 (TLS 1.2/1.3)"| Server
    subgraph Host["Control VPS (unprivileged pocketops user)"]
        Server["pocketops-server (stdlib Python + SQLite)"]
        Web["HTTP / SSL Checker"]
    end
    Server -->|"Restricted SSH forced command (pocketops-probe)"| N1["Server 1 (nginx, Docker)"]
    Server -->|"Restricted SSH forced command (pocketops-probe)"| N2["Server 2 (PostgreSQL, Redis)"]
    Server -->|"Local probe"| Host
    Server -->|"Bot API alerts & daily summary"| Phone
```

---

## Screenshots

![PocketOps dashboard](docs/dashboard.png)

![PocketOps backup 2FA web login](docs/login-2fa.png)

---

## Why PocketOps vs Grafana / Uptime Kuma?

| Feature | **PocketOps** | Grafana + Prometheus | Uptime Kuma |
|---|---|---|---|
| **Footprint** | **~30 MB RAM**, 1 Python file, zero pip deps | 1–2 GB RAM, multiple containers | ~150–300 MB RAM (Node/Docker) |
| **Control from phone** | Restart `systemd` / Docker, `apt upgrade`, `reboot` | Read-only graphs | Read-only uptime |
| **HTTP + SSL expiry** | Built-in (`<= 14d` alerts) | Needs Blackbox Exporter | Built-in |
| **Auth** | Telegram HMAC + **offline 2FA TOTP** + `fail2ban` | Separate OAuth/passwords | Login/password |
| **Deploy time** | ~2 min via `./deploy.sh` (Ansible) | Hours of YAML/dashboards | 5 min Docker |

---

## Security Architecture

- **Restricted SSH probe:** `pocketops` connects over a dedicated ED25519 SSH key locked in `authorized_keys` with `from="<control_ip>",command="/usr/local/bin/pocketops-probe",restrict` (no interactive shell, no TCP/X11 forwarding).
- **Allowlisted actions:** `ssh`/`sshd` and `pocketops` can never be restarted remotely; service names and container names are strictly validated against `/etc/pocketops-probe.json` and `docker ps`.
- **Unprivileged daemon:** runs under dedicated `pocketops` system user with `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`.
- **Worker-thread TLS & hardening:** TLS handshakes happen inside bounded worker threads with 10s socket timeouts (prevents slowloris TLS DoS), `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, strict DOM HTML escaping, per-IP rate limiting (`429`), and an automatic `fail2ban` jail.
- **Offline 2FA TOTP (RFC 6238):** pure-Python 6-digit TOTP compatible with Microsoft Authenticator, Google Authenticator, and Apple Passwords — works even without internet access on your control plane.

---

## Scope & Roadmap

PocketOps is built specifically for small setups — not as a replacement for Prometheus/Grafana on dozens of hosts.

**Current defaults (v0.1.0):**
- Up to **3 Linux nodes** (CPU, RAM, disk, load, uptime, `fail2ban` status, pending apt updates).
- Up to **3 HTTP/SSL endpoints** with expiry alerts (`<= 14d`).
- Remote restart for allowlisted `systemd` services and Docker containers, plus `apt upgrade` and `reboot`.
- 3-day SQLite history retention, single admin.

**Planned next:**
- Viewing recent `journalctl` and `docker logs` from the panel.
- Support for more than 3 nodes with basic grouping/tags.
- Custom allowlisted commands (backups, cache flush, deploy hooks).

---

## Prerequisites

1. **Linux Servers:** 1–3 fresh or existing **Ubuntu 24.04/26.04** or **Debian 12/13** VPS instances with NTP synced (`timedatectl status`).
2. **SSH Keys (required before running `./deploy.sh`):**
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/pocketops -C "pocketops-admin"
   ssh-copy-id -i ~/.ssh/pocketops.pub root@<SERVER_IP>
   ```
   > **Note:** Ansible disables SSH password authentication for security. Keep a backup of your private SSH key.
3. **DNS A-Record:** Point a domain/subdomain (e.g., `ops.example.com`) to the IP of the server hosting PocketOps before running `./deploy.sh` (needed for Let's Encrypt TLS). If using Cloudflare, set **DNS only** (grey cloud).
4. **Cloud Firewall (Security Groups):** Allow `22/tcp` on all nodes, plus `80/tcp` (ACME renewals) and `9443/tcp` (PocketOps UI) on the control host.
5. **Telegram Bot (optional):** Create a bot via `@BotFather`, get your numeric user ID from `@userinfobot`, and set the bot Menu Button URL to `https://ops.example.com:9443/`.

---

## Quick Start

```bash
git clone https://github.com/morion89/pocketops.git
cd pocketops
./deploy.sh
```

`./deploy.sh` automatically creates `.venv/`, installs `ansible-core` and `pyyaml`, runs `wizard.py` to generate `inventory.yml` and local secrets (all gitignored), deploys everything with Ansible, and runs `ansible/verify.yml` (including E2E 2FA login and TLS DoS checks).

### Useful Commands
```bash
./deploy.sh --wizard        # Re-run interactive configuration wizard
./deploy.sh --verify-only   # Re-run all security & health checks
./deploy.sh --reinstall     # Clean stale artifacts (keeping TLS certs) and redeploy cleanly
./deploy.sh --cleanup       # Remove PocketOps from all servers (keeps your SSH key/port)
```

---

## Backup 2FA Web Login (Microsoft / Google Authenticator)

At the end of setup, PocketOps prints your `URL`, 24-char `Password`, and `TOTP Secret` (`otpauth://...`).
1. Open **Microsoft Authenticator** / **Google Authenticator** → `+` → *Other account* → *Enter code manually*.
2. Enter account name `PocketOps` and your **TOTP Secret**.
3. Open `https://ops.example.com:9443/` in any browser outside Telegram to sign in with password + 6-digit code.

---

## Resource Footprint

PocketOps uses ~30 MB RAM on the control node and runs fine on entry-level VPS instances (`1 vCPU / 512 MB–1 GB RAM`) running Ubuntu 24.04/26.04 or Debian 12/13.

---

## License

MIT — see [LICENSE](LICENSE).
