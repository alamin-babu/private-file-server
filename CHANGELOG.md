# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/).

## [1.5.0] - 2026-12-20

### Added / Changed

- **Redesigned file section for huge folders** — server-side pagination
  (24/48/96/200 per page, or any `?per=` up to 200) with numbered pager +
  go-to-page; Recent/Starred/Search are paginated too, so a folder with
  10,000 files renders one page, not 10,000 cards.
- **Server-side sorting** (name/dates/size, folders first) so sorting is
  correct across pages; the toolbar sort/per-page selects submit to the
  server instead of only reordering the visible page.
- **Folder tree in the sidebar** — jump to any folder (depth ≤ 3, capped
  with a search hint), current folder highlighted.
- **Performance**: name-sorted listings stat only the rows on the current
  page (light `scandir` first); storage totals and the folder tree are
  cached for 15s and invalidated on every upload/delete/rename/mkdir/trash
  change instead of re-walking the whole tree per request.
- Grid cards get type-coloured icon tiles and hover lift.

## [1.4.0] - 2026-12-20

### Added / Changed

- **Tabbed Admin** — Overview / Users / Sessions / Shares / Backups /
  Audit Log are now focused sub-pages (`/admin/users`, `/admin/sessions`, …)
  with a pill tab bar, instead of one long scrolling page. Actions redirect
  back to their own tab; the Users tab has a live filter.
- **Vector-themed background** — subtle SVG dot/wave pattern plus soft brand
  glows behind every page (including the login screen).
- **Accent colour themes** — Indigo (default), Violet, Emerald, Sky, Rose,
  Amber from the top-bar picker; remembered per browser, recolours the
  whole UI including gradients and the vector backdrop.
- Admin overview gains quick-manage links with live counts.

## [1.3.0] - 2026-12-20

### Added

- **Profile page (`/profile`) for every account** — role/status, this-session
  details (IP/device/expiry), change password (other sessions signed out),
  and 2FA enrolment for non-admin users too (previously admin-only).
- **QR code enrolment for 2FA** — scannable QR generated locally by a
  dependency-free encoder (verified module-for-module against a reference
  implementation); the secret never leaves your PC. Manual key still shown.
- **Paginated, filterable audit log (`/admin/audit`)** — 25/50/100 per page,
  Prev/Next + page status, text filter across event/user/IP/detail, plus the
  existing full export. Dashboard shows only the latest 10.
- **Consistent app shell** — sidebar now stays on Admin, Trash, Profile and
  Audit pages (previously replaced by a top bar); sidebar user card links
  to the profile.
- Minor fixes: folders can be starred/shared (shared folder downloads as ZIP),
  global search includes folders, favicon no longer redirects to login,
  styled admin-only page, theme toggle on login/2FA pages.

## [1.2.0] - 2026-12-20

### Added

- **App-shell UI** — sidebar navigation (Files / Recent / Starred / Trash /
  Admin), storage meter, global search (`Ctrl+K`), grid-first file cards,
  file details pop-up, per-file type icons, dark/light theme.
- **Trash / recycle bin** — deletes are restorable; restore or delete
  forever from the Trash page.
- **Favorites & Recent** — per-user starred files and recently opened files.
- **Global search** across all folders.
- **Rename** files/folders in place.
- **Folder ZIP download** — download any folder as a ZIP.
- **Share links** — expiring, revocable public download links per file
  (manageable from the admin dashboard).
- Leaner README: about → quick start → details in collapsible sections.

## [1.1.0] - 2026-12-20

### Added

- **Owner dashboard (`/admin`)** — live stats (uptime, requests, downloads,
  uploads, logins OK/failed, storage, disk free), active sessions with
  one-click revoke, recent activity, and full audit-log export.
- **Audit log** — every security-relevant event (logins, 2FA, downloads,
  uploads, deletes, user changes, backups) appended to a local JSONL log in
  `data/audit.log`. All telemetry stays on your own machine.
- **Multi-user accounts with roles** — `admin` (full control), `user`
  (browse/upload/download), `viewer` (read-only). Create/disable/delete
  users, change roles, reset passwords from the dashboard or CLI
  (`--add-user`, `--list-users`, `--remove-user`, `--reset-password`,
  `--disable-user`, `--enable-user`). Disabling kicks live sessions instantly.
- **Two-factor login (TOTP)** — optional per-user authenticator-app second
  factor with single-use recovery codes, enrolled from `/admin`.
- **One-click backups** — ZIP archives of `shared/` from the dashboard.
- **Storage quota** — optional `max_storage_mb` cap in `config.json`.
- **Setup wizards** — `setup.bat` (Windows) and `setup.sh` (macOS/Linux)
  check prerequisites, create the admin account, and offer start modes.
- **New UI** — modern responsive design (light/dark theme), search, sorting,
  list/grid views, per-file type icons, upload progress bar, full-window
  drag-and-drop, in-browser preview modal, toast notifications.
- Automatic migration of v1.0 single-user `config.json` files.

## [1.0.0] - 2026-12-19

### Added

- First public release: a zero-dependency (Python standard library only),
  password-protected personal file server.
- Browse, download (with range/resume support), preview (images, PDF, text),
  upload (drag & drop, never overwrites), create folders, delete files.
- Security hardening: PBKDF2 password hashing, rate-limited login,
  server-side sessions, CSRF tokens, path-traversal protection, dotfile
  blocking, and security headers on every response.
- Windows launchers:
  - `start-permanent.bat` — permanent `*.ts.net` link via Tailscale Funnel
  - `start-with-tunnel.bat` — temporary `*.trycloudflare.com` link (no account)
  - `start-server-only.bat` — local only
  - `install-autostart.bat` / `stop-permanent.bat`
- Automated test suite (`tests/`) and GitHub Actions CI.
