#!/usr/bin/env bash
# Use PassGate with nothing but stellar-cli and the attestor tool.
#
#   scripts/cli_walkthrough.sh --network testnet   # or --network local
#
# Every command below is what a funder, two attestors and a solver would run
# themselves; docs/INTEGRATE.md explains each one. Throwaway identities are kept
# in a temporary stellar config directory that is deleted on exit, and no
# secret is printed. Needs stellar-cli 30.0.1, python with the repo's
# requirements (scripts/setup_wsl.sh), and iverilog.
set -euo pipefail

NET=testnet
if [ "${1:-}" = "--network" ]; then NET="${2:?network}"; fi
cd "$(dirname "$0")/.."
PY="${PY:-.venv/bin/python}"
export PYTHONPATH=attestor:cli

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
st() { stellar --config-dir "$WORK/stellar" "$@"; }
say() { printf '\n## %s\n' "$*"; }
hash_of() { sha256sum "$1" | cut -c1-64; }

SPEC=examples/fifo/SPEC.md
TB=examples/fifo/hidden_tb.v
RTL=examples/fifo/solutions/fixed.v

say "1. identities (funder and solver funded by friendbot; attestors need no XLM)"
st keys generate funder --network "$NET" --fund >/dev/null 2>&1
st keys generate solver --network "$NET" --fund >/dev/null 2>&1
st keys generate att0 >/dev/null 2>&1
st keys generate att1 >/dev/null 2>&1
echo "funder $(st keys address funder)"
echo "solver $(st keys address solver)"

say "2. deploy the committed wasm (or reuse an existing PassGate contract ID)"
CID=$(st contract deploy --wasm dist/passgate.wasm --source funder --network "$NET" 2>/dev/null)
XLM=$(st contract id asset --asset native --network "$NET")
echo "contract $CID"
echo "XLM SAC  $XLM"

say "3. each attestor gives the funder its ed25519 public key"
A0=$(PASSGATE_ATTESTOR_SECRET=$(st keys show att0) "$PY" -m passgate_attestor pubkey)
A1=$(PASSGATE_ATTESTOR_SECRET=$(st keys show att1) "$PY" -m passgate_attestor pubkey)
echo "att0 $A0"
echo "att1 $A1"

say "4. funder posts a 10 XLM bounty, 2-of-2 attestors, 7-day deadline"
DEADLINE=$(( $(date +%s) + 7 * 24 * 3600 ))
BID=$(st contract invoke --id "$CID" --source funder --network "$NET" -- post_bounty \
  --funder funder --token "$XLM" --amount 100000000 \
  --spec_hash "$(hash_of "$SPEC")" --tb_commit "$(hash_of "$TB")" \
  --attestors "[\"$A0\",\"$A1\"]" --pq_attestors '[]' \
  --threshold 2 --deadline "$DEADLINE" 2>/dev/null)
echo "bounty id $BID"

say "5. each attestor runs the hidden testbench on the solver's RTL and signs"
SOLVER=$(st keys address solver)
for i in 0 1; do
  PASSGATE_ATTESTOR_SECRET=$(st keys show "att$i") "$PY" -m passgate_attestor attest \
    --contract "$CID" --bounty "$BID" --solver "$SOLVER" \
    --rtl "$RTL" --tb "$TB" --tb-commit "$(hash_of "$TB")" --out "$WORK/att$i.json" >/dev/null
  "$PY" -c "import json,sys; a=json.load(open(sys.argv[1])); print('att$i verdict', a['verdict'], '-', a['reason'])" "$WORK/att$i.json"
done

say "6. anyone submits the claim; the contract checks both signatures and pays"
ATTS=$("$PY" -m passgate_attestor claim-args --attestors "$A0,$A1" "$WORK/att0.json" "$WORK/att1.json")
st contract invoke --id "$CID" --source solver --network "$NET" -- claim \
  --bounty_id "$BID" --solver solver --rtl_hash "$(hash_of "$RTL")" --attestations "$ATTS" \
  >/dev/null 2>&1
echo "claim sent"

say "7. funder reveals the hidden testbench; the contract checks it against tb_commit"
st contract invoke --id "$CID" --source funder --network "$NET" -- reveal_testbench \
  --bounty_id "$BID" --testbench "$("$PY" -c "import sys; print(open(sys.argv[1], 'rb').read().hex())" "$TB")" >/dev/null 2>&1
echo "testbench revealed"

say "8. read the bounty back (simulation only, nothing is sent)"
st contract invoke --id "$CID" --source funder --network "$NET" --send no -- get_bounty \
  --bounty_id "$BID" 2>/dev/null \
  | "$PY" -c "import json,sys; b=json.load(sys.stdin); print('status', ['Open', 'Paid', 'Refunded'][b['status']], '| solver', b['solver'], '| tb_revealed', b['tb_revealed'])"

echo
echo "done: contract $CID bounty $BID on $NET"
