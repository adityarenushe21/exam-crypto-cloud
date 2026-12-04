# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault - start the whole system with ONE command (Windows PowerShell).
#
#   .\start.ps1                 demo: simulated blockchain, local disk storage
#   .\start.ps1 -RealChain      + a real Ethereum node (Hardhat), the smart contracts and the gateway (needs Node.js 18+)
#   .\start.ps1 -Reset          delete old papers, audit log and alerts first (keeps keys and accounts)
#   .\start.ps1 -Port 8000      choose the dashboard port
# If PowerShell blocks the script once:  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
param([switch]$RealChain, [switch]$Reset, [int]$Port = 8000)
$ErrorActionPreference = "Continue"
$Root = $PSScriptRoot; Set-Location $Root
$State = Join-Path $Root ".examvault"; $Logs = Join-Path $State "logs"
New-Item -ItemType Directory -Force $Logs | Out-Null

function Say($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Ok($m)  { Write-Host "  + $m" -ForegroundColor Green }
function Warn($m){ Write-Host "  ! $m" -ForegroundColor Yellow }
function Die($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }
function Wait-Port($port, $seconds) {
  for ($i = 0; $i -lt $seconds; $i++) {
    try { $c = New-Object Net.Sockets.TcpClient; $c.Connect("127.0.0.1", $port); $c.Close(); return $true } catch { Start-Sleep 1 }
  }
  return $false
}

# ---------------------------------------------------------------- 1. Python
Say "1/5 Python environment"
$Py = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) {
  python -m venv .venv
  if (-not (Test-Path $Py)) { Die "could not create .venv - install Python 3.12+ from python.org (tick 'Add to PATH')" }
  Ok "created .venv"
}
& $Py -c "import cryptography, flask, sklearn, joblib" 2>$null
if ($LASTEXITCODE -ne 0) {
  Say "    installing Python packages (first run only, 1-3 minutes)..."
  & $Py -m pip install -q --upgrade pip
  & $Py -m pip install -q -r core_crypto\requirements.txt -r ai_detection\requirements.txt
  if ($LASTEXITCODE -ne 0) { Die "pip install failed" }
}
Ok ("packages ready (" + (& $Py --version) + ")")

# ------------------------------------------------------------ 2. keys + users
Say "2/5 Keys and demo accounts"
$PassFile = Join-Path $State "passphrase"
$KeyFile = "core_crypto\keys\authority_mldsa65_private.pem"
if ($env:EXAM_KEY_PASSPHRASE) { $Pass = $env:EXAM_KEY_PASSPHRASE }
elseif (Test-Path $PassFile) { $Pass = Get-Content -Raw $PassFile }
elseif (Test-Path $KeyFile) {
  $sec = Read-Host "    Key passphrase you chose earlier (saved in .examvault\passphrase for next time)" -AsSecureString
  $Pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
  Set-Content -NoNewline -Path $PassFile -Value $Pass
} else {
  $Pass = (& $Py -c "import secrets; print(secrets.token_urlsafe(24))").Trim()
  Set-Content -NoNewline -Path $PassFile -Value $Pass
}
$env:EXAM_KEY_PASSPHRASE = $Pass
if (-not (Test-Path $KeyFile)) {
  Push-Location core_crypto; & $Py -m examcrypto init-keys | Out-Null; $code = $LASTEXITCODE; Pop-Location
  if ($code -ne 0) { Die "creating keys failed" }
  Ok "created post-quantum keys (ML-KEM-768, ML-DSA-65) in core_crypto\keys\"
  Warn "DEMO: the key passphrase is saved in .examvault\passphrase. In production it is typed at start and never stored."
} else {
  Push-Location core_crypto
  & $Py -c "from examcrypto.cli import KEYS_DIR; from examcrypto.keystore import KeyStore; import os; KeyStore(KEYS_DIR).signer_private(os.environ['EXAM_KEY_PASSPHRASE'].encode())" 2>$null
  $code = $LASTEXITCODE; Pop-Location
  if ($code -ne 0) { Remove-Item -Force $PassFile -ErrorAction SilentlyContinue; Die "wrong key passphrase - run .\start.ps1 again and retype it" }
  Ok "keys unlocked"
}
if (-not (Test-Path "core_crypto\keys\users.json")) {
  Push-Location control_center; & $Py -m controlcenter demo-users | Out-File -Encoding utf8 (Join-Path $State "demo_accounts.txt"); Pop-Location
  Ok "created demo accounts admin1, auditor1, authority1, officer1 (passwords in .examvault\demo_accounts.txt)"
} else { Ok "accounts exist" }
if ($Reset) {
  foreach ($d in "papers", "events", "alerts", "blockchain_mock") {
    $p = Join-Path "core_crypto\local_storage" $d; if (Test-Path $p) { Remove-Item -Recurse -Force $p }
  }
  Ok "reset: old papers, audit log, alerts and simulated chain deleted"
}

# ------------------------------------------------------------ 3. blockchain
Say "3/5 Blockchain"
$env:EXAM_DEMO_MODE = "1"
$Extra = @(); $Procs = @()
if ($RealChain) {
  if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Die "Node.js 18+ is needed for -RealChain (nodejs.org, LTS)" }
  $BC = Join-Path $Root "blockchain\examvault\blockchain"
  foreach ($d in (Join-Path $Root "blockchain\examvault\packages\crypto"), $BC) {
    if (-not (Test-Path (Join-Path $d "node_modules"))) { Say "    npm install in $d (first run only)..."; Push-Location $d; npm ci --no-audit --no-fund --loglevel=error; Pop-Location }
  }
  $env:USE_SOLCJS = "1"; $env:HARDHAT_DISABLE_TELEMETRY_PROMPT = "true"
  Push-Location $BC; npx hardhat compile --quiet | Out-Null; Pop-Location
  if (Wait-Port 8545 1) { Die "port 8545 is busy (another Hardhat node?) - close it first" }
  $Procs += Start-Process cmd.exe -ArgumentList "/c npx hardhat node > `"$Logs\hardhat.log`" 2>&1" -WorkingDirectory $BC -PassThru -WindowStyle Hidden
  if (-not (Wait-Port 8545 90)) { Die "Hardhat node did not start (see .examvault\logs\hardhat.log)" }
  Ok "Ethereum node (Hardhat) on 127.0.0.1:8545"
  Push-Location $BC; cmd /c "npx hardhat run scripts/setup-local.js --network localhost > `"$Logs\deploy.log`" 2>&1"; $code = $LASTEXITCODE; Pop-Location
  if ($code -ne 0) { Die "deploying contracts failed (see .examvault\logs\deploy.log)" }
  Ok "contracts deployed"
  $env:GATEWAY_DEV_CUSTODIANS = "1"
  $Procs += Start-Process cmd.exe -ArgumentList "/c npx hardhat run gateway/server.js --network localhost > `"$Logs\gateway.log`" 2>&1" -WorkingDirectory $BC -PassThru -WindowStyle Hidden
  if (-not (Wait-Port 8546 90)) { Die "gateway did not start (see .examvault\logs\gateway.log)" }
  Ok "chain gateway on 127.0.0.1:8546 (demo custodians on)"
  $env:EXAM_CHAIN = "gateway"; $Extra += "--flag-on-chain"
  if (-not $Reset -and (Test-Path "core_crypto\local_storage\papers")) { Warn "papers sealed before this start are NOT on this new chain. Use -Reset for a clean demo." }
} else {
  Remove-Item Env:\EXAM_CHAIN -ErrorAction SilentlyContinue
  Ok "simulated blockchain (same rules as the contract). Use -RealChain for a real Ethereum node."
}

# ---------------------------------------------------------------- 4/5 server
Say "4/5 Storage"
Ok "local disk: core_crypto\local_storage\ (Amazon S3 is used on the AWS server: ./start.sh --s3 BUCKET)"
Say "5/5 Dashboard"
Write-Host ""
Write-Host "    ExamVault is starting on http://127.0.0.1:$Port" -ForegroundColor Green
Write-Host "    Open it in your browser and use the one-click demo sign-in buttons. Stop: Ctrl+C"
Write-Host ""
Push-Location control_center
try { & $Py -m controlcenter serve --port $Port @Extra 2>&1 | Tee-Object -FilePath (Join-Path $Logs "server.log") }
finally {
  Pop-Location
  foreach ($p in $Procs) { if ($p -and -not $p.HasExited) { taskkill /PID $p.Id /T /F | Out-Null } }
}
