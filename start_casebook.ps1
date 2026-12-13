$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $Python)) {
    Write-Host "Virtual environment not found at $Python" -ForegroundColor Red
    exit 1
}

$Url = "http://127.0.0.1:8444"
Write-Host "Starting Casebook on $Url ..." -ForegroundColor Cyan
Start-Job -ScriptBlock {
    Start-Sleep -Seconds 2
    Start-Process $using:Url
} | Out-Null

Set-Location $Root
& $Python -m uvicorn kit.app:app --host 127.0.0.1 --port 8444
