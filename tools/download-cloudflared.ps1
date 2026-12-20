# Downloads the official cloudflared.exe (Cloudflare Tunnel) into tools\
$ErrorActionPreference = "Stop"

$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outFile  = Join-Path $toolsDir "cloudflared.exe"
$url      = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"

Write-Host "Downloading cloudflared from:"
Write-Host "  $url"
Invoke-WebRequest -Uri $url -OutFile $outFile -UseBasicParsing

if ((Get-Item $outFile).Length -lt 1MB) {
    throw "Downloaded file looks too small - download may have failed."
}

Write-Host ""
& $outFile --version
Write-Host "Installed: $outFile"
