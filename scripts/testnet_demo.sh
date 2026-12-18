#!/usr/bin/env bash
# Run the full PassGate flow and record it, then verify the record read-only.
#   scripts/testnet_demo.sh --network testnet   # the recorded run linked from the README
#   scripts/testnet_demo.sh --network local     # same code against `make local-up`
# Accounts are generated for this run only. Secret keys are never printed or saved;
# the output holds public keys, contract IDs, transaction hashes and links.
set -euo pipefail
cd "$(dirname "$0")/.."

NETWORK=testnet
while [[ $# -gt 0 ]]; do
  case "$1" in
    --network) NETWORK="$2"; shift 2 ;;
    *) echo "usage: $0 --network local|testnet" >&2; exit 2 ;;
  esac
done
case "$NETWORK" in local|testnet) ;; *) echo "network must be local or testnet" >&2; exit 2 ;; esac

command -v iverilog >/dev/null || { echo "iverilog not found: run scripts/setup_wsl.sh" >&2; exit 1; }
PY="${PY:-.venv/bin/python}"
if [[ "$PY" == ".venv/bin/python" ]]; then make -s venv; fi
export PYTHONPATH=attestor:cli

echo "### demo ($NETWORK) $(date -u +%Y-%m-%dT%H:%M:%SZ)"
$PY -m passgate_cli demo --network "$NETWORK" --record
echo
echo "### verify ($NETWORK)"
$PY -m passgate_cli verify --network "$NETWORK" | tee "runs/$NETWORK-verify.txt"
echo
echo "Saved: runs/$NETWORK-demo.txt runs/$NETWORK-demo.json runs/$NETWORK-verify.txt deployments/$NETWORK.json"
