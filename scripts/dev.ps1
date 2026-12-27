<#
.SYNOPSIS
  Zero-cost local Windows launcher for MizanGuard (no Docker or paid API keys required).
  Starts AuditService, RagEngine, AuthService, DocumentService, and YarpApiGateway,
  seeds the 8-document Persian enterprise corpus, and opens http://localhost:5000.
#>
param(
  [switch]$UseLocalDb = $true,
  [switch]$UseOllama = $false
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$AuthProvider = if ($UseLocalDb) { "SqlServer" } else { "Sqlite" }
$LlmProvider = if ($UseOllama) { "ollama" } else { "extractive" }

$env:MIZANGUARD_DEMO_MODE = "true"
Write-Host "Starting MizanGuard services (Auth DB: $AuthProvider, LLM: $LlmProvider)..." -ForegroundColor Cyan

$procs = @()

try {
  # 1. AuditService (:5103)
  $procs += Start-Process -FilePath "dotnet" -ArgumentList "run --project src/Services/Audit/Audit.API --urls http://127.0.0.1:5103 --no-launch-profile" -PassThru -WindowStyle Minimized

  # 2. RagEngine (:5200)
  $env:AUDIT_SERVICE_URL = "http://127.0.0.1:5103"
  $env:LLM_PROVIDER = $LlmProvider
  $pyExe = Join-Path $Root ".venv/Scripts/python.exe"
  if (-not (Test-Path $pyExe)) { $pyExe = "python" }
  $procs += Start-Process -FilePath $pyExe -ArgumentList "-m uvicorn app.main:app --host 127.0.0.1 --port 5200" -WorkingDirectory (Join-Path $Root "src/RagEngine") -PassThru -WindowStyle Minimized

  # 3. AuthService (:5101)
  $env:DatabaseProvider = $AuthProvider
  $procs += Start-Process -FilePath "dotnet" -ArgumentList "run --project src/Services/Auth/Auth.API --urls http://127.0.0.1:5101 --no-launch-profile" -PassThru -WindowStyle Minimized

  # 4. DocumentService (:5102)
  $env:DatabaseProvider = "Sqlite"
  $env:CorpusDir = Join-Path $Root "eval/datasets/persian_corpus"
  $procs += Start-Process -FilePath "dotnet" -ArgumentList "run --project src/Services/Documents/Documents.API --urls http://127.0.0.1:5102 --no-launch-profile" -PassThru -WindowStyle Minimized

  # 5. YarpApiGateway (:5000)
  $procs += Start-Process -FilePath "dotnet" -ArgumentList "run --project src/ApiGateways/YarpApiGateway --urls http://127.0.0.1:5000 --no-launch-profile" -PassThru -WindowStyle Minimized

  Write-Host "Waiting for services to pass /health checks..." -ForegroundColor Yellow
  $urls = @(
    "http://127.0.0.1:5103/health",
    "http://127.0.0.1:5200/health",
    "http://127.0.0.1:5101/health",
    "http://127.0.0.1:5102/health",
    "http://127.0.0.1:5000/health"
  )
  foreach ($u in $urls) {
    $ok = $false
    for ($i = 0; $i -lt 45; $i++) {
      try {
        $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 2
        if ($r.StatusCode -eq 200) { $ok = $true; break }
      } catch {
        Start-Sleep -Milliseconds 800
      }
    }
    if (-not $ok) { throw "Service did not become healthy: $u" }
    Write-Host "  [OK] $u" -ForegroundColor Green
  }

  Write-Host "Seeding 8 Persian enterprise circulars (including 1401->1404 supersession and poisoned doc)..." -ForegroundColor Cyan
  $seedRes = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5102/internal/docs/seed-corpus"
  Write-Host "  [OK] Seeded $($seedRes.seeded) documents." -ForegroundColor Green

  Write-Host "`nMizanGuard is LIVE at http://localhost:5000" -ForegroundColor Green
  Write-Host "Press Ctrl+C to stop all services." -ForegroundColor DarkGray
  while ($true) { Start-Sleep -Seconds 2 }
}
finally {
  Write-Host "`nStopping MizanGuard services..." -ForegroundColor Yellow
  foreach ($p in $procs) {
    if ($p -and -not $p.HasExited) {
      Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
  }
}
