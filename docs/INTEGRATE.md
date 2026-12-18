# Using PassGate in your own project

You need stellar-cli 30.0.1, Python 3.10+ with `requirements.txt`, and Icarus Verilog.
`scripts/setup_wsl.sh --dev` installs all three on Ubuntu or WSL.

`scripts/cli_walkthrough.sh --network testnet` runs steps 1 to 5 (an ed25519-only bounty:
post, attest, claim, reveal) with throwaway identities. The hybrid keys, refund and
reverify paths are run by `make demo` and the tests. A recorded run on a local chain is in
[`runs/local-cli-walkthrough.txt`](../runs/local-cli-walkthrough.txt).

## Roles

| Role | Needs | Does |
|---|---|---|
| Funder | a funded Stellar account, the spec and a hidden testbench | posts the bounty, later reveals the testbench |
| Attestor (n of them) | an ed25519 key (and optionally an ML-DSA-44 seed); a copy of the hidden testbench | runs the testbench on submitted RTL, signs PASS or FAIL |
| Solver | a Stellar address | sends RTL to the attestors, submits the claim |

## 1. Attestors publish their keys

```bash
export PYTHONPATH=attestor:cli
export PASSGATE_ATTESTOR_SECRET=S...          # the attestor's own secret seed, never shared
python -m passgate_attestor pubkey             # raw ed25519 key, hex
# hybrid bounties only:
export PASSGATE_ATTESTOR_PQ_SEED=<64 hex chars> # 32 random bytes, e.g. from `openssl rand -hex 32`
python -m passgate_attestor pq-pubkey          # ML-DSA-44 key, 1312 bytes, hex
```

## 2. The funder posts a bounty

```bash
CID=C...                                       # a PassGate deployment, or deploy dist/passgate.wasm
TOKEN=$(stellar contract id asset --asset native --network testnet)   # or a USDC SAC
stellar contract invoke --id $CID --source funder --network testnet -- post_bounty \
  --funder funder --token $TOKEN --amount 100000000 \
  --spec_hash $(sha256sum SPEC.md | cut -c1-64) \
  --tb_commit $(sha256sum hidden_tb.v | cut -c1-64) \
  --attestors '["<att0 hex>","<att1 hex>"]' --pq_attestors '[]' \
  --threshold 2 --deadline $(( $(date +%s) + 7*24*3600 ))
```

The call returns the bounty id. For a hybrid bounty, pass one ML-DSA-44 key per attestor in
`--pq_attestors`, in the same order as `--attestors`.

Before posting, add a random comment line to the hidden testbench (for example
`// salt: <openssl rand -hex 16>`). `tb_commit` is an unsalted SHA-256, so a testbench that
someone could guess byte for byte could otherwise be checked against it.

## 3. Attestors check the solver's RTL

```bash
python -m passgate_attestor attest --contract $CID --bounty 0 --solver G... \
  --rtl dut.v --tb hidden_tb.v --tb-commit <tb_commit hex> --out att0.json
```

The attestor signs whatever the simulation says. `--tb-commit` makes it refuse to sign if its
copy of the testbench is not the one the bounty committed to. With
`PASSGATE_ATTESTOR_PQ_SEED` set it also signs with ML-DSA-44.

## 4. The solver (or anyone) claims

```bash
ATTS=$(python -m passgate_attestor claim-args --attestors <att0 hex>,<att1 hex> att0.json att1.json)
stellar contract invoke --id $CID --source solver --network testnet -- claim \
  --bounty_id 0 --solver G... --rtl_hash $(sha256sum dut.v | cut -c1-64) --attestations "$ATTS"
```

`claim-args` checks each file's signature and verdict and puts the attestations in the
bounty's attestor order. The reward goes to `--solver`, whoever sends the transaction.

## 5. After the bounty closes

```bash
# the funder reveals the testbench; the contract checks it against tb_commit
stellar contract invoke --id $CID --source funder --network testnet -- reveal_testbench \
  --bounty_id 0 --testbench $(python3 -c "print(open('hidden_tb.v','rb').read().hex())")
# an unclaimed bounty: anyone can return it to the funder after the deadline
stellar contract invoke --id $CID --source funder --network testnet -- refund --bounty_id 0
# anyone with the RTL can re-check a published attestation
python -m passgate_attestor reverify att0.json --rtl dut.v --tb hidden_tb.v
```

## Before you rely on it

Read [SECURITY.md](../SECURITY.md) and [docs/SECURITY-REVIEW.md](SECURITY-REVIEW.md). In short:
solvers should work only on bounties whose attestors they trust to be independent of the
funder, and should check that `token` is the asset they expect. The contract has not been
audited.
