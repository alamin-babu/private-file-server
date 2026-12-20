@echo off
title Private File Server + Cloudflare Tunnel
cd /d "%~dp0"

if not exist config.json (
    echo No config found. Running one-time setup...
    python server.py --setup
    if errorlevel 1 (
        echo Setup failed.
        pause
        exit /b 1
    )
)

if not exist tools\cloudflared.exe (
    echo cloudflared not found - downloading the official Cloudflare binary...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\download-cloudflared.ps1"
    if errorlevel 1 (
        echo.
        echo Download failed. Check your internet connection and try again,
        echo or download cloudflared manually - see README.md
        pause
        exit /b 1
    )
)

echo.
echo Starting file server in a new window - keep it open while you use it...
start "File Server - KEEP OPEN" cmd /k "title File Server - KEEP OPEN & python server.py"
timeout /t 2 /nobreak >nul

echo.
echo ============================================================
echo  Starting Cloudflare Tunnel...
echo  Look below for a line like:
echo     https://something-random.trycloudflare.com
echo  That is your private link. Share it only with yourself -
echo  you still need your username/password to get in.
echo  The URL changes every time you restart this.
echo ============================================================
echo.
"%~dp0tools\cloudflared.exe" tunnel --url http://127.0.0.1:8000 --no-autoupdate

echo.
echo Tunnel stopped.
pause
