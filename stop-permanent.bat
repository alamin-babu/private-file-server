@echo off
title Stop permanent link
cd /d "%~dp0"

set "TS="
where tailscale >nul 2>&1 && set "TS=tailscale"
if not defined TS if exist "C:\Program Files\Tailscale\tailscale.exe" set "TS=C:\Program Files\Tailscale\tailscale.exe"

if not defined TS (
    echo Tailscale not found - nothing to stop.
    pause
    exit /b 1
)

echo Turning OFF the public permanent link...
"%TS%" funnel --https=443 8000 off
echo.
echo Link is off. Your files are no longer reachable from the internet.
echo ^(The local file server may still be running - close its window to stop it too.^)
pause
