# Permanent link via Tailscale Funnel.
# URL looks like https://your-pc-name.your-tailnet.ts.net and never changes.
# Your server.py password login still protects every file on top of it.
param([switch]$NoBrowser)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Find-Tailscale {
    $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $p = "C:\Program Files\Tailscale\tailscale.exe"
    if (Test-Path $p) { return $p }
    return $null
}

Write-Host ""
Write-Host "=== Private File Server - PERMANENT link ==="
Write-Host ""

# --- 1. Tailscale installed? ---
$ts = Find-Tailscale
if (-not $ts) {
    Write-Host "Tailscale is not installed yet."
    Write-Host "Downloading the official installer from pkgs.tailscale.com ..."
    $installer = Join-Path $PSScriptRoot "tailscale-setup.exe"
    if (-not (Test-Path $installer)) {
        Invoke-WebRequest -Uri "https://pkgs.tailscale.com/stable/tailscale-setup-latest.exe" -OutFile $installer -UseBasicParsing
    }
    Write-Host ""
    Write-Host "Opening the installer now."
    Write-Host ">>> Click 'Install', wait for it to finish, then close it <<<"
    Write-Host ">>> Then run start-permanent.bat again <<<"
    Start-Process $installer
    return
}

Write-Host "Tailscale found: $ts"
& $ts version

# --- 2. Logged in? (first run opens your browser - that login is YOU clicking) ---
for ($i = 1; $i -le 3; $i++) {
    $null = & $ts status 2>$null
    if ($LASTEXITCODE -eq 0) { break }
    if ($i -eq 1) {
        Write-Host ""
        Write-Host "Not logged in yet (or Tailscale is still connecting)."
        Write-Host "Running 'tailscale up' - a browser window will open."
        Write-Host ">>> Sign in there with Google / Microsoft / email and approve <<<"
        & $ts up
    } else {
        Write-Host "Still waiting for Tailscale to connect... ($i/3)"
        Start-Sleep -Seconds 5
    }
}

# --- 3. File server running on 127.0.0.1:8000? ---
$serverUp = $false
try {
    $r = Invoke-WebRequest "http://127.0.0.1:8000/health" -UseBasicParsing -TimeoutSec 3
    if ($r.Content -match "ok") { $serverUp = $true }
} catch {}

if (-not $serverUp) {
    Write-Host ""
    Write-Host "Starting the file server in a new window - keep that window open..."
    Start-Process "cmd.exe" -ArgumentList '/k', 'title File Server - KEEP OPEN && python server.py' -WorkingDirectory $root
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Seconds 1
        try {
            $r = Invoke-WebRequest "http://127.0.0.1:8000/health" -UseBasicParsing -TimeoutSec 2
            if ($r.Content -match "ok") { $serverUp = $true; break }
        } catch {}
    }
}
if (-not $serverUp) {
    Write-Host "ERROR: file server did not start. Is Python installed? Run: python --version"
    return
}
Write-Host "File server is running locally."

# --- 4. Funnel on (permanent, survives reboots once enabled with --bg) ---
Write-Host ""
Write-Host "Enabling the permanent public link (Funnel)..."
Write-Host ">>> If a browser tab opens asking to enable Funnel, click approve there <<<"
& $ts funnel --bg 8000

Start-Sleep -Seconds 2
$statusText = (& $ts funnel status 2>&1 | Out-String)
Write-Host ""
Write-Host $statusText

# --- 5. Work out + save the permanent URL ---
$url = $null
if ($statusText -match 'https://[^\s\)\]]+\.ts\.net[^\s\)\]]*') {
    $url = $Matches[0]
}
if (-not $url) {
    try {
        $json = (& $ts status --json 2>$null | Out-String) | ConvertFrom-Json
        $dns = $json.Self.DNSName.TrimEnd('.')
        if ($dns) { $url = "https://$dns" }
    } catch {}
}

$urlFile = Join-Path $root "permanent-url.txt"
if ($url) {
    @(
        "Your PERMANENT private-files link (never changes):",
        $url,
        "",
        "Open it in any browser and log in with your server username/password.",
        "Your PC must stay on and the file-server window must stay open.",
        "Saved by start-permanent.bat on $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
    ) | Set-Content -Path $urlFile -Encoding utf8

    Write-Host "============================================================"
    Write-Host "  YOUR PERMANENT LINK:"
    Write-Host "  $url"
    Write-Host "  (also saved to permanent-url.txt)"
    Write-Host "============================================================"
    if (-not $NoBrowser) {
        Write-Host "Opening it in your browser..."
        Start-Process $url
    }
} else {
    Write-Host "Funnel was enabled but the URL could not be read automatically."
    Write-Host "Run this command to see it:  tailscale funnel status"
}
