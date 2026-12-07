# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report issues privately using GitHub Private Vulnerability Reporting:
- Open https://github.com/morion89/pocketops/security/advisories/new (or go to the **Security** tab -> **Report a vulnerability**).

When reporting, please include:
- Which component/file is affected (`pocketops-server.py`, `pocketops-probe.py`, `wizard.py`, or an Ansible role)
- Steps or a minimal proof-of-concept to reproduce the issue
- Potential impact (e.g., auth bypass, command injection, privilege escalation, or denial of service)

As a solo-maintained open-source project, reports are acknowledged on a best-effort basis within **72 hours**, and fixes are coordinated before any public disclosure.

## Security Boundaries & Scope

PocketOps is designed around a small, auditable surface area:
- **SSH forced-command isolation:** `pocketops-probe` runs over a dedicated ED25519 key restricted via `from=...,command="/usr/local/bin/pocketops-probe",restrict` in `authorized_keys`.
- **Restart allowlist:** `ssh`/`sshd` and `pocketops` itself are hard-blocked from remote restarts; service and container names are checked against `/etc/pocketops-probe.json` and `docker ps`.
- **Authentication:** Telegram `initData` HMAC-SHA256 verification and offline RFC 6238 2FA TOTP + HMAC-signed `HttpOnly; Secure; SameSite=Strict` session cookies.
- **Web server & hardening:** Worker-thread TLS handshakes with socket timeouts (`SecureThreadingHTTPServer`), per-IP rate limiting, `fail2ban` `AUTH_FAIL` jail, and Ansible SSH/UFW baseline rules.
