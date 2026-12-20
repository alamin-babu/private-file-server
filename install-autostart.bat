@echo off
title Install autostart (server starts when you log in to Windows)
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$startup = [Environment]::GetFolderPath('Startup');" ^
  "$ws = New-Object -ComObject WScript.Shell;" ^
  "$s = $ws.CreateShortcut((Join-Path $startup 'Private File Server.lnk'));" ^
  "$s.TargetPath = Join-Path '%~dp0' 'start-permanent.bat';" ^
  "$s.Arguments = '-NoBrowser';" ^
  "$s.WorkingDirectory = '%~dp0';" ^
  "$s.Description = 'Private file server with permanent link';" ^
  "$s.Save(); Write-Host 'Autostart installed:' (Join-Path $startup 'Private File Server.lnk')"

echo.
echo Done. From now on, the server + permanent link start automatically
echo every time you log in to Windows. Keep the server window open.
echo To remove autostart later, delete the shortcut above from the Startup folder.
pause
