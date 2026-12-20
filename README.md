# 🔒 Private File Server

**Your own private cloud, running on your own PC — free, secure, reachable from anywhere.**

A single-file Python file server (standard library only, **zero dependencies**).
Put files in `shared/`, start it once, and open your personal link in any
browser to browse, preview, download and upload them — protected by password
login, multi-user roles and optional 2FA. No server bill, no port forwarding,
no database. Your PC must stay on while in use — that's the only trade-off.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![Dependencies: none](https://img.shields.io/badge/Dependencies-none-brightgreen.svg)](#)
[![Platform](https://img.shields.io/badge/Platform-Windows%20·%20macOS%20·%20Linux-lightgrey.svg)](#)

**Highlights** — 🎛️ Tabbed owner dashboard (Overview/Users/Sessions/Shares/Backups/Audit) ·
📜 Paginated audit log (100% local) · 👥 Multi-user roles (`admin`/`user`/`viewer`) ·
📱 2FA with scannable QR + recovery codes · 👤 Profile page for every user ·
🗑️ Restorable trash · ⭐ Favorites & 🕐 Recent · 🔎 Global search · 📄 Paginated folders (10k+ files fine) + sidebar folder tree ·
🔗 Expiring share links · ⬇️ Folder-as-ZIP downloads ·
🎨 Vector backdrop + 6 accent themes + dark/light UI

---

## 🚀 Quick start

**Windows**

1. Put files in the `shared\` folder.
2. Double-click **`setup.bat`** → create your admin username/password.
3. Choose **1) Permanent link**, click through the Tailscale installer once,
   sign in in the browser (free account) and approve.
4. Open your permanent `https://….ts.net` link, log in, done — bookmark it.

**macOS / Linux**

```bash
./setup.sh                     # wizard (checks Python, account, start mode)
# or manually:
python3 server.py --setup      # admin account -> config.json (hashed)
python3 server.py &            # http://127.0.0.1:8000
tailscale funnel --bg 8000     # permanent link (after: tailscale up)
```

![File browser](docs/screenshots/file-browser.jpg)

Every account also gets a **profile page** (`/profile`) — change password,
see this session's IP/device, and enrol in 2FA by scanning a QR code
(generated locally; the secret never leaves your PC):

![Profile and 2FA QR](docs/screenshots/profile-2fa-qr.jpg)

---

## 🎛️ Owner dashboard & security

Log in as admin → **⚙️ Admin**: a tabbed control centre — **Overview**
(live stats, latest activity), **Users** (create/filter/manage accounts),
**Sessions** (revoke in one click), **Shares**, **Backups** (ZIP of
`shared/`), and the **Audit log** (latest 10 on Overview, full
paginated/filterable history at `/admin/audit`). Actions return you to
their own tab. **All telemetry is local — nothing leaves your PC.**

![Admin Users tab](docs/screenshots/admin-users.jpg)

| Protection | How |
|---|---|
| Passwords | PBKDF2-HMAC-SHA256, 600k iterations, random salt |
| 2FA | TOTP authenticator codes + single-use recovery codes (enable in `/admin`) |
| Attacks | Per-IP login rate-limit, CSRF tokens, path-traversal & dotfile blocking |
| Exposure | Binds `127.0.0.1` only — always via tunnel, never port-forward `:8000` |
| Roles | `viewer` is read-only (enforced server-side); only admins see `/admin` |

Keep your password 12+ characters and don't post your link publicly — anyone
with the link sees the login page. Enable 2FA for admin accounts.

<details>
<summary><b>🔗 Link options</b> (permanent vs temporary vs own domain)</summary>

| Option | URL | Changes? | Account |
|---|---|---|---|
| **Tailscale Funnel** ⭐ | `https://pc.your-tailnet.ts.net` | Never | Free Tailscale |
| Cloudflare Quick Tunnel | `https://random.trycloudflare.com` | Every restart | None |
| Cloudflare named tunnel | `https://files.yourdomain.com` | Never | Free Cloudflare + domain |
| Local only | `http://127.0.0.1:8000` | — | None |

Own domain: `cloudflared tunnel create my-files` →
`cloudflared tunnel route dns my-files files.yourdomain.com` →
`cloudflared tunnel run my-files` (point at `http://127.0.0.1:8000`).
Optional: Cloudflare **Access** (email/Google OTP) in front of the login.

Windows scripts: `start-permanent.bat` · `start-with-tunnel.bat` (temporary) ·
`start-server-only.bat` · `install-autostart.bat` · `stop-permanent.bat`
</details>

<details>
<summary><b>⚙️ Configuration & user management (CLI)</b></summary>

`config.json` (created by setup, git-ignored; v1.0 configs migrate automatically):

| Key | Default | Meaning |
|---|---|---|
| `host` / `port` | `127.0.0.1` / `8000` | Bind address (update tunnel cmd if changed) |
| `max_upload_mb` | `2048` | Single-upload cap |
| `max_storage_mb` | `0` | Total `shared/` cap (`0` = unlimited) |
| `session_hours` | `168` | Login lifetime |
| `audit_log` | `data/audit.log` | Local audit log path |

```bash
python server.py --add-user sara --user-role user      # roles: admin | user | viewer
python server.py --add-user dad  --user-role viewer    # read-only
python server.py --list-users                          # --reset-password <name>
python server.py --disable-user <name>                 # instant sign-out everywhere
python server.py --enable-user <name>                  # --remove-user <name>
python server.py --disable-totp <name>                 # PC-owner 2FA recovery
python server.py --version
```
</details>

<details>
<summary><b>❓ Troubleshooting</b></summary>

- **Python not found** — install from [python.org](https://www.python.org), tick *"Add python.exe to PATH"*.
- **Port 8000 busy** — change `port` in `config.json` and your tunnel command.
- **Forgot password / lost 2FA** — at your PC: `--reset-password <user>` / `--disable-totp <user>` (or use a recovery code).
- **Login loops** — use the `https://` URL and clear site cookies.
- **Firewall prompt** — allow Python/tunnel on *Private* networks only.
- **Account compromised?** — `/admin`: revoke sessions, disable account, reset password.
</details>

<details>
<summary><b>🧪 Development</b></summary>

```bash
python -m unittest discover -s tests -v   # 30 end-to-end tests, no dependencies
python -m py_compile server.py
```

CI: Ubuntu + Windows, Python 3.11–3.13. See [`CONTRIBUTING.md`](CONTRIBUTING.md) ·
[`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md)

```
server.py            the whole server (stdlib only)
setup.bat / .sh      first-run wizard
start-*.bat          Windows launchers (permanent / temporary / local / autostart)
tools/               PowerShell helpers (official tunnel binaries on demand)
tests/               end-to-end tests        docs/screenshots/  README images
shared/              YOUR files (git-ignored) data/              audit log + backups (git-ignored)
```
</details>

---

## 📄 License

MIT — use, fork, modify freely. See [`LICENSE`](LICENSE).

*“Let me just grab that file from my home PC” should cost zero dollars.* ☕
