#!/usr/bin/env bash
set -euo pipefail

BIN="./target/release/bleep-cli"
RPC="${BLEEP_RPC:-http://127.0.0.1:8545}"

function usage() {
  cat <<EOF
Usage: $0 --to <BLEEP_ADDRESS> --amount <INTEGER_BASE_UNITS>

Environment:
  BLEEP_RPC              RPC endpoint (default: http://127.0.0.1:8545)
  BLEEP_WALLET_PASSWORD  Wallet password if encrypted
  BLEEP_JWT_TOKEN        Server-issued session token for transaction submission

Example (1 BLEEP = 100,000,000 base units):
  BLEEP_WALLET_PASSWORD="correct-horse-battery-staple" \
  $0 --to BLEEP20000000000000000000000000000000000000000 --amount 100000000
EOF
  exit 1
}

if [[ ! -x "$BIN" ]]; then
  echo "Error: $BIN not found. Build it first with: cargo build --release --bin bleep-cli"
  exit 1
fi

TO=""
AMOUNT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --to)
      TO="$2"
      shift 2
      ;;
    --amount)
      AMOUNT="$2"
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done

if [[ -z "$TO" || -z "$AMOUNT" ]]; then
  usage
fi

echo "Checking RPC endpoint: $RPC"
if ! curl -sS --fail --connect-timeout 5 "$RPC/rpc/health" >/dev/null; then
  echo "Error: RPC endpoint not reachable at $RPC"
  echo "Start the node with: ./target/release/bleep"
  exit 1
fi

echo "Submitting transaction to $TO for amount $AMOUNT base units..."
"$BIN" tx send "$TO" "$AMOUNT"
