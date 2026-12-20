@echo off
title Private File Server (local only)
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

echo.
echo Running locally at http://127.0.0.1:8000
echo Use start-with-tunnel.bat if you want to reach it from anywhere.
echo.
python server.py
pause
