# Security policy

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems.

Use GitHub's private vulnerability reporting ("Report a vulnerability" under
the repository's **Security** tab), or contact the maintainer through their
GitHub profile.

Please include: affected version/commit, steps to reproduce, and impact.
You'll get an acknowledgement as soon as possible, and credit in the fix
release if you'd like it.

## Scope / hardening guidance for users

- Use a **strong, unique password** (12+ characters) — it is the only thing
  protecting your files once the link is public.
- Never commit `config.json` (password hash), `permanent-url.txt`, or files
  from `shared/`. All three are git-ignored; check `git status` before pushing.
- Dotfiles in `shared/` (`.env`, `.secret`, ...) are blocked by the server,
  but don't store secrets there anyway.
- Keep Python, Tailscale, and cloudflared updated.
- This project deliberately binds to `127.0.0.1`. Do **not** port-forward
  port 8000 directly to the internet — always go through a tunnel
  (Tailscale Funnel or Cloudflare Tunnel), which provides HTTPS.
