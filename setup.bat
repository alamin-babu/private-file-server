@echo off
title Private File Server - Setup wizard
cd /d "%~dp0"

echo ============================================
echo   Private File Server - one-time setup
echo ============================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [X] Python was not found.
    echo     Install Python 3.11+ from https://python.org
    echo     IMPORTANT: tick "Add python.exe to PATH" during install.
    pause
    exit /b 1
)
for /f "tokens=*" %%v in ('python --version 2^>^&1') do echo [OK] %%v

if not exist shared mkdir shared

if not exist config.json (
    echo.
    echo Creating your admin account...
    python server.py --setup
    if errorlevel 1 (
        echo Setup failed.
        pause
        exit /b 1
    )
) else (
    echo [OK] config.json already exists - keeping your current account.
)

echo.
echo Setup complete. How do you want to start?
echo   1) PERMANENT link - Tailscale Funnel, same URL forever [Recommended]
echo   2) Temporary link - Cloudflare, no account, changes each restart
echo   3) Local only     - http://127.0.0.1:8000 on this PC
echo   0) Exit - start later with a start-*.bat file
echo.
set /p mode=Choose [1]: 
if "%mode%"=="" set mode=1

if "%mode%"=="1" goto permanent
if "%mode%"=="2" goto temporary
if "%mode%"=="3" goto local
goto done

:permanent
call "%~dp0start-permanent.bat"
goto done

:temporary
call "%~dp0start-with-tunnel.bat"
goto done

:local
call "%~dp0start-server-only.bat"
goto done

:done
