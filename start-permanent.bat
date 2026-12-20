@echo off
title Private File Server - PERMANENT link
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

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\start-permanent.ps1" %*

if "%~1"=="-NoBrowser" exit /b 0
echo.
echo Keep the "File Server - KEEP OPEN" window open while you use your link.
pause
