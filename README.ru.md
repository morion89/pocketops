# PocketOps

[English](README.md) · [Русский](README.ru.md)

Небольшая self-hosted панель мониторинга и перезапуска сервисов для 1–3 Linux VPS на стандартном Python 3 + SQLite и Ansible. Потребляет ~30 МБ RAM, не требует Grafana, Prometheus или постоянных агентов на серверах. Работает в **Telegram Mini App**, а если Telegram недоступен — открывается в обычном браузере по HTTPS с **автономной 2FA TOTP**.

```mermaid
flowchart LR
    Phone["Telegram Mini App (или браузер + 2FA TOTP)"] -->|"HTTPS :9443 (TLS 1.2/1.3)"| Server
    subgraph Host["Управляющий VPS (непривилегированный pocketops)"]
        Server["pocketops-server (stdlib Python + SQLite)"]
        Web["Проверка HTTP и срока SSL"]
    end
    Server -->|"Ограниченный SSH forced command (pocketops-probe)"| N1["Сервер 1 (nginx, Docker)"]
    Server -->|"Ограниченный SSH forced command (pocketops-probe)"| N2["Сервер 2 (PostgreSQL, Redis)"]
    Server -->|"Локальный probe"| Host
    Server -->|"Алерты и ежедневные сводки"| Phone
```

---

## Скриншоты

![Панель PocketOps](docs/dashboard-ru.png)

![Резервный веб-вход с 2FA TOTP](docs/login-2fa.png)

---

## Зачем PocketOps вместо Grafana / Uptime Kuma?

| Критерий | **PocketOps** | Grafana + Prometheus | Uptime Kuma |
|---|---|---|---|
| **Ресурсы** | **~30 МБ RAM**, 1 Python-файл, 0 pip-зависимостей | 1–2 ГБ RAM, несколько контейнеров | ~150–300 МБ RAM |
| **Управление с телефона** | Рестарт `systemd` и Docker, `apt upgrade`, `reboot` | Только графики | Только пинг |
| **HTTP + срок SSL** | Из коробки (алерты за `<= 14 дн.`) | Нужен Blackbox Exporter | Из коробки |
| **Авторизация** | Подпись Telegram + **офлайн 2FA TOTP** + `fail2ban` | Отдельная настройка | Логин/пароль |
| **Установка** | ~2 минуты через `./deploy.sh` | Часы настройки YAML | 5 минут Docker |

---

## Модель безопасности

- **Ограниченный SSH-доступ:** у мониторинга отдельный ED25519-ключ с `from="<ip>",command="/usr/local/bin/pocketops-probe",restrict` в `authorized_keys` — никакого интерактивного шелла.
- **Белый список действий:** `ssh`/`sshd` и сам `pocketops` жёстко запрещены к перезапуску; службы и контейнеры проверяются по `/etc/pocketops-probe.json` и списку `docker ps`.
- **Непривилегированный сервис:** работает под системным пользователем `pocketops` (`NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`).
- **Защита веб-сервера:** TLS-хендшейки вынесены в worker-потоки с таймаутом 10с (защита от TLS DoS), включены `HSTS`, `nosniff`, `Cache-Control: no-store`, экранирование DOM от XSS, `rate-limit` (`429`) и отдельный джейл `fail2ban`.
- **Автономная 2FA TOTP (RFC 6238):** 6-значные одноразовые коды совместимы с Microsoft Authenticator, Google Authenticator и Паролями Apple.

---

## Ограничения и планы

PocketOps сделан именно под небольшие личные инсталляции и не пытается заменить Prometheus/Grafana на десятках серверов.

**Что есть сейчас (v0.1.0):**
- До **3 Linux-серверов** (CPU, RAM, диск, Load, Uptime, статус `fail2ban`, счётчик обновлений apt).
- До **3 HTTP/SSL-проверок** с алертами при истечении сертификата (`<= 14 дн.`).
- Перезапуск разрешённых `systemd`-служб и Docker-контейнеров, `apt upgrade` и `reboot` с телефона.
- Хранение истории в SQLite за 3 дня, один администратор.

**В планах:**
- Просмотр хвоста логов `journalctl` и `docker logs` прямо из панели.
- Поддержка больше 3 серверов и простая группировка.
- Пользовательские разрешённые команды (бэкапы, сброс кэша и т.п.).

---

## Пререквизиты (подготовка перед запуском)

1. **Серверы:** 1–3 VPS на **Ubuntu 24.04/26.04** или **Debian 12/13** с синхронизированным временем (`timedatectl status`).
2. **SSH-ключ (обязательно до запуска):**
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/pocketops -C "pocketops-admin"
   ssh-copy-id -i ~/.ssh/pocketops.pub root@<IP_СЕРВЕРА>
   ```
   > **Важно:** скрипт отключает вход по паролю в `sshd`. Сохраните резервную копию ключа `~/.ssh/pocketops`.
3. **DNS A-запись:** до запуска `./deploy.sh` направьте домен (например, `ops.example.com`) на IP сервера, где будет работать PocketOps (для выпуска TLS Let's Encrypt). Если используете Cloudflare — проксирование (оранжевое облако) должно быть **выключено** (*DNS only*).
4. **Порты у хостера:** откройте `22/tcp` на всех серверах, а на управляющем сервере также `80/tcp` (продление Let's Encrypt) и `9443/tcp` (веб-интерфейс и Mini App).
5. **Telegram-бот (опционально):** создайте бота через `@BotFather`, узнайте свой числовой ID в `@userinfobot` и укажите URL `https://ops.example.com:9443/` в кнопке меню бота (`/setmenubutton`).

---

## Быстрый старт

```bash
git clone https://github.com/morion89/pocketops.git
cd pocketops
./deploy.sh
```

Скрипт `./deploy.sh` сам создаст `.venv`, установит Ansible, запустит мастер `wizard.py` (сгенерирует `inventory.yml`, секреты и 2FA-ключи локально — всё в `.gitignore`), настроит серверы и выполнит `ansible/verify.yml`.

### Восстановление и очистка серверов
```bash
./deploy.sh --wizard        # Изменить конфигурацию через мастер
./deploy.sh --verify-only   # Повторно прогнать все проверки безопасности
./deploy.sh --reinstall     # Снести зависшие хвосты (сохранив TLS) и развернуть заново
./deploy.sh --cleanup       # Полностью удалить PocketOps с серверов (SSH-ключ и порт 22 сохраняются)
```

---

## Настройка резервного входа 2FA (Microsoft / Google Authenticator)

После установки Ansible выведет URL, пароль (24 символа) и `TOTP Secret`:
1. В **Microsoft Authenticator** нажмите **`+`** → *Другая учётная запись* → *Ввести код вручную*.
2. Укажите имя `PocketOps` и выданный `TOTP Secret`.
3. Откройте `https://ops.example.com:9443/` в любом браузере и войдите по паролю и 6-значному коду.

---

## Требования к ресурсам

PocketOps занимает ~30 МБ RAM на управляющем сервере и спокойно работает на минимальных VPS (`1 vCPU / 512 MB–1 GB RAM`) под Ubuntu 24.04/26.04 или Debian 12/13.

---

## Лицензия

MIT — см. [LICENSE](LICENSE).
