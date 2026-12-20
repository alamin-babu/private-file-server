#!/usr/bin/env sh
# Private File Server - one-time setup wizard (macOS / Linux)
set -eu
cd "$(dirname "$0")"

echo "============================================"
echo "  Private File Server - one-time setup"
echo "============================================"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[X] python3 was not found. Install Python 3.11+ first:"
    echo "    macOS:  brew install python   (or python.org installer)"
    echo "    Debian: sudo apt install python3"
    exit 1
fi
echo "[OK] $(python3 --version)"

mkdir -p shared

if [ ! -f config.json ]; then
    echo ""
    echo "Creating your admin account..."
    python3 server.py --setup
else
    echo "[OK] config.json already exists - keeping your current account."
fi

echo ""
echo "Setup complete. How do you want to start?"
echo "  1) PERMANENT link - Tailscale Funnel, same URL forever [Recommended]"
echo "  2) Temporary link - Cloudflare, no account, changes each restart"
echo "  3) Local only     - http://127.0.0.1:8000 on this PC"
printf "Choose [1]: "
read -r mode
mode=${mode:-1}

case "$mode" in
    1)
        if ! command -v tailscale >/dev/null 2>&1; then
            echo "[X] Tailscale is not installed. Get it from https://tailscale.com/download"
            echo "    then run:  tailscale up && python3 server.py &"
            echo "    and:       tailscale funnel --bg 8000"
            exit 1
        fi
        python3 server.py &
        tailscale funnel --bg 8000 || true
        echo ""
        echo "Your permanent link:"
        tailscale funnel status || true
        wait
        ;;
    2)
        python3 server.py &
        if command -v cloudflared >/dev/null 2>&1; then
            cloudflared tunnel --url http://127.0.0.1:8000
        else
            echo "[X] cloudflared not found - download it from"
            echo "    https://github.com/cloudflare/cloudflared/releases"
            echo "    Server is running locally at http://127.0.0.1:8000"
            wait
        fi
        ;;
    3)
        exec python3 server.py
        ;;
    *)
        echo "Exited. Start anytime with:  python3 server.py"
        ;;
esac
