#!/usr/bin/env bash
# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault - start the whole system with ONE command (Linux / macOS / AWS EC2).
#
#   ./start.sh                  demo: simulated blockchain, local disk storage
#   ./start.sh --real-chain     + a real Ethereum node (Hardhat), the smart contracts and the gateway
#   ./start.sh --s3 BUCKET      store encrypted papers in a private Amazon S3 bucket (EC2 IAM role)
#   ./start.sh --reset          delete old papers, audit log and alerts first (keeps keys and accounts)
#   ./start.sh --bg             run in the background (tmux session "examvault")
#   ./start.sh --stop           stop a background run
#   ./start.sh --port 8000      choose the dashboard port (default 8000)
# Options combine:  ./start.sh --real-chain --s3 my-bucket --reset --bg
#
# Everything the script creates stays inside this folder (.venv/, .examvault/, core_crypto/keys/, ...).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
STATE="$ROOT/.examvault"; LOGS="$STATE/logs"; mkdir -p "$LOGS"; chmod 700 "$STATE"
PORT=8000; REAL=0; S3=""; KMS=""; RESET=0; BG=0; ARGS=("$@")

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
wait_port() { for _ in $(seq 1 "${2:-60}"); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 1; done; return 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --real-chain) REAL=1 ;;
    --s3) S3="${2:-}"; [ -n "$S3" ] || die "--s3 needs a bucket name"; shift ;;
    --kms) KMS="${2:-}"; shift ;;
    --reset) RESET=1 ;;
    --bg) BG=1 ;;
    --port) PORT="${2:-8000}"; shift ;;
    --stop) tmux kill-session -t examvault 2>/dev/null && echo "stopped" || echo "not running"; exit 0 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) die "unknown option $1 (try --help)" ;;
  esac
  shift
done

if [ "$BG" = 1 ]; then
  command -v tmux >/dev/null || die "tmux is not installed (sudo apt install -y tmux)"
  tmux has-session -t examvault 2>/dev/null && die "already running - see it with: tmux attach -t examvault   (stop: ./start.sh --stop)"
  # Ask for anything interactive now, then hand over to tmux.
  [ -f "$STATE/passphrase" ] || [ -n "${EXAM_KEY_PASSPHRASE:-}" ] || [ ! -f core_crypto/keys/authority_mldsa65_private.pem ] || {
    read -rsp "Key passphrase (typed once, kept only in .examvault/passphrase for demo restarts): " P; echo
    umask 077; printf '%s' "$P" > "$STATE/passphrase"; }
  rm -f "$LOGS/server.log"
  NOBG=(); for a in "${ARGS[@]}"; do [ "$a" != "--bg" ] && NOBG+=("$a"); done
  tmux new-session -d -s examvault "cd '$ROOT' && ./start.sh ${NOBG[*]-}; echo; echo 'ExamVault stopped - press Enter'; read"
  say "Started in the background (tmux session 'examvault')."
  echo "    watch it:  tmux attach -t examvault     (leave again: Ctrl+B then D)"
  echo "    stop it:   ./start.sh --stop"
  for _ in $(seq 1 240); do grep -q "Control center on" "$LOGS/server.log" 2>/dev/null && break; sleep 1; done
  grep -q "Control center on" "$LOGS/server.log" 2>/dev/null && ok "dashboard is up on port $PORT" || warn "still starting - check: tmux attach -t examvault"
  exit 0
fi

# ---------------------------------------------------------------- 1. Python
say "1/5 Python environment"
PY="$ROOT/.venv/bin/python"
if [ ! -x "$PY" ]; then
  python3 -m venv .venv 2>/dev/null || die "could not create .venv - run: sudo apt install -y python3-venv"
  ok "created .venv"
fi
if ! "$PY" -c "import cryptography, flask, sklearn, joblib" 2>/dev/null; then
  say "    installing Python packages (first run only, 1-3 minutes)..."
  "$PY" -m pip install -q --upgrade pip
  "$PY" -m pip install -q -r core_crypto/requirements.txt -r ai_detection/requirements.txt
fi
if [ -n "$S3" ] && ! "$PY" -c "import boto3" 2>/dev/null; then "$PY" -m pip install -q -r core_crypto/requirements-aws.txt; fi
ok "packages ready ($("$PY" --version))"

# ------------------------------------------------------------ 2. keys + users
say "2/5 Keys and demo accounts"
if [ -n "${EXAM_KEY_PASSPHRASE:-}" ]; then :
elif [ -f "$STATE/passphrase" ]; then EXAM_KEY_PASSPHRASE="$(cat "$STATE/passphrase")"
elif [ -f core_crypto/keys/authority_mldsa65_private.pem ]; then
  read -rsp "    Key passphrase you chose earlier (saved in .examvault/passphrase for next time): " EXAM_KEY_PASSPHRASE; echo
  umask 077; printf '%s' "$EXAM_KEY_PASSPHRASE" > "$STATE/passphrase"
else
  EXAM_KEY_PASSPHRASE="$("$PY" -c 'import secrets; print(secrets.token_urlsafe(24))')"
  umask 077; printf '%s' "$EXAM_KEY_PASSPHRASE" > "$STATE/passphrase"
fi
export EXAM_KEY_PASSPHRASE
if [ ! -f core_crypto/keys/authority_mldsa65_private.pem ]; then
  (cd core_crypto && "$PY" -m examcrypto init-keys >/dev/null) || die "creating keys failed"
  ok "created post-quantum keys (ML-KEM-768, ML-DSA-65) in core_crypto/keys/"
  warn "DEMO: the key passphrase is saved in .examvault/passphrase. In production it is typed at start and never stored."
else
  (cd core_crypto && "$PY" -c "from examcrypto.cli import KEYS_DIR; from examcrypto.keystore import KeyStore; import os; KeyStore(KEYS_DIR).signer_private(os.environ['EXAM_KEY_PASSPHRASE'].encode())" 2>/dev/null) \
    || { rm -f "$STATE/passphrase"; die "wrong key passphrase - run ./start.sh again and retype it"; }
  ok "keys unlocked"
fi
if [ ! -f core_crypto/keys/users.json ]; then
  (cd control_center && "$PY" -m controlcenter demo-users) > "$STATE/demo_accounts.txt"; chmod 600 "$STATE/demo_accounts.txt"
  ok "created demo accounts admin1, auditor1, authority1, officer1 (passwords in .examvault/demo_accounts.txt)"
else
  ok "accounts exist"
fi
if [ "$RESET" = 1 ]; then
  rm -rf core_crypto/local_storage/papers core_crypto/local_storage/events core_crypto/local_storage/alerts core_crypto/local_storage/blockchain_mock
  ok "reset: old papers, audit log, alerts and simulated chain deleted"
fi

# ------------------------------------------------------------ 3. blockchain
say "3/5 Blockchain"
PIDS=()
cleanup() { for p in "${PIDS[@]-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM
export EXAM_DEMO_MODE=1
EXTRA=()
if [ "$REAL" = 1 ]; then
  command -v node >/dev/null || die "Node.js is needed for --real-chain: sudo apt install -y nodejs npm   (Node 18 or newer)"
  NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"; [ "$NODE_MAJOR" -ge 18 ] || die "Node $NODE_MAJOR is too old; need 18+"
  BC="$ROOT/blockchain/examvault/blockchain"
  for d in "$ROOT/blockchain/examvault/packages/crypto" "$BC"; do
    [ -d "$d/node_modules" ] || { say "    npm install in ${d#$ROOT/} (first run only)..."; (cd "$d" && npm ci --no-audit --no-fund --loglevel=error); }
  done
  export USE_SOLCJS=1                       # bundled compiler: no download needed
  export HARDHAT_DISABLE_TELEMETRY_PROMPT=true   # never stop and ask a question
  (cd "$BC" && npx hardhat compile --quiet >/dev/null) || die "contract compile failed"
  (exec 3<>/dev/tcp/127.0.0.1/8545) 2>/dev/null && die "port 8545 is busy (another Hardhat node?) - stop it first"
  (cd "$BC" && exec npx hardhat node > "$LOGS/hardhat.log" 2>&1) & PIDS+=($!)
  wait_port 8545 90 || die "Hardhat node did not start (see .examvault/logs/hardhat.log)"
  ok "Ethereum node (Hardhat) on 127.0.0.1:8545"
  (cd "$BC" && npx hardhat run scripts/setup-local.js --network localhost > "$LOGS/deploy.log" 2>&1) || die "deploying contracts failed (see .examvault/logs/deploy.log)"
  ok "contracts deployed: $(grep -o '"ExamVault": "[^"]*"' "$LOGS/deploy.log" | cut -d'"' -f4)"
  (cd "$BC" && GATEWAY_DEV_CUSTODIANS=1 exec npx hardhat run gateway/server.js --network localhost > "$LOGS/gateway.log" 2>&1) & PIDS+=($!)
  wait_port 8546 90 || die "gateway did not start (see .examvault/logs/gateway.log)"
  ok "chain gateway on 127.0.0.1:8546 (demo custodians on)"
  export EXAM_CHAIN=gateway
  EXTRA+=(--flag-on-chain)
  if ls core_crypto/local_storage/papers/* >/dev/null 2>&1 && [ "$RESET" != 1 ]; then
    warn "papers sealed before this start are NOT on this new chain (a Hardhat node starts empty). Use --reset for a clean demo."
  fi
else
  ok "simulated blockchain (same rules as the contract). Use --real-chain for a real Ethereum node."
fi

# ---------------------------------------------------------------- 4. storage
say "4/5 Storage"
if [ -n "$S3" ]; then
  export EXAM_STORAGE=s3 EXAM_S3_BUCKET="$S3"
  [ -n "$KMS" ] && export EXAM_S3_KMS_KEY_ID="$KMS"
  if [ -z "${AWS_REGION:-}" ]; then
    T=$(curl -s -m 1 -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)
    [ -n "$T" ] && export AWS_REGION=$(curl -s -m 1 -H "X-aws-ec2-metadata-token: $T" http://169.254.169.254/latest/meta-data/placement/region || true)
  fi
  "$PY" - <<'EOF' || die "cannot use the S3 bucket - see README section 'AWS S3' (IAM role attached? bucket name and region right?)"
import os, boto3
s3 = boto3.client("s3", region_name=os.environ.get("AWS_REGION"))
s3.head_bucket(Bucket=os.environ["EXAM_S3_BUCKET"])
s3.list_objects_v2(Bucket=os.environ["EXAM_S3_BUCKET"], MaxKeys=1)
EOF
  ok "Amazon S3 bucket s3://$S3 (${AWS_REGION:-default region}) reachable with the server's IAM role"
  [ "$RESET" = 1 ] && warn "--reset does not delete objects in S3; old papers there stay listed"
else
  ok "local disk: core_crypto/local_storage/ (use --s3 BUCKET for Amazon S3)"
fi

# ---------------------------------------------------------------- 5. server
say "5/5 Dashboard"
IP="$(curl -s -m 1 https://checkip.amazonaws.com 2>/dev/null || true)"
cat <<EOF

  ┌──────────────────────────────────────────────────────────────────────────┐
    ExamVault is starting on http://127.0.0.1:$PORT  (this machine only)
    Sign in with the one-click demo buttons on the login page.
EOF
if [ -n "$IP" ] && [ -n "${SSH_CONNECTION:-}" ]; then cat <<EOF
    You are on a server. On YOUR LAPTOP run (keep that window open):
      ssh -i examvault-key.pem -N -L $PORT:127.0.0.1:$PORT ubuntu@$IP
    then open http://localhost:$PORT in your browser.
EOF
fi
cat <<EOF
    Stop: Ctrl+C   (or ./start.sh --stop when started with --bg)
  └──────────────────────────────────────────────────────────────────────────┘

EOF
cd control_center
"$PY" -m controlcenter serve --port "$PORT" ${EXTRA[@]+"${EXTRA[@]}"} 2>&1 | tee "$LOGS/server.log"
