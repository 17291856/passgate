# PassGate

**Pay when the tests pass.** PassGate is a Soroban escrow for hardware bug bounties:
the reward is released only when enough independent attestors sign that the solver's
Verilog passed a hidden testbench the funder committed to on-chain. After the bounty
closes, the funder reveals that testbench on-chain, so anyone can re-run the check.
A funder can also make a bounty **hybrid post-quantum**: each attestor then signs with
both ed25519 and ML-DSA-44 (FIPS 204), and the contract checks both on-chain with the
`ml_dsa_44_verify` host function that Protocol 30 added to Soroban.


PassGate is a payment-condition primitive, not a bounty website: one contract, one
attestor tool, and a demo that runs the whole flow on Stellar testnet.

## Verify in 2 minutes

| | |
|---|---|
| Testnet contract | CDQPQXU2TWSNCUSSX2WSIZL3D4M3OM4CS7F2OV6TTQ7F4NAZTPIJ5XVW ([stellar.expert](https://stellar.expert/explorer/testnet/contract/CDQPQXU2TWSNCUSSX2WSIZL3D4M3OM4CS7F2OV6TTQ7F4NAZTPIJ5XVW)) |
| Recorded run | [`runs/testnet-demo.txt`](runs/testnet-demo.txt), every transaction with its stellar.expert link |
| Recorded check | [`runs/testnet-verify.txt`](runs/testnet-verify.txt) |
| Browse it | `make web`, then open http://localhost:8080/ ([web viewer](#web-viewer)) |

```bash
scripts/setup_wsl.sh     # Ubuntu / WSL: python3-venv + iverilog, then a .venv
make verify              # read-only: no keys, no transactions
```

`make verify` reads [`deployments/testnet.json`](deployments/testnet.json) and checks,
using only public RPC reads and the files in this repo:

1. the wasm deployed at that contract ID is byte-identical to `dist/passgate.wasm`;
2. each bounty's spec hash and testbench commitment match `examples/*`;
3. each bounty paid out for `solutions/fixed.v`, to the recorded solver, and its hidden
   testbench was revealed on-chain;
4. on your machine, `fixed.v` passes and `buggy.v` fails each hidden testbench;
5. every recorded attestation signature verifies against the attestor keys stored in
   the bounty, over the message the contract itself builds (for the hybrid `uart_rx`
   bounty, both the ed25519 and the ML-DSA-44 signature);
6. the refund-demo bounty was refunded after its deadline.

Want to see it happen instead? `make demo-testnet` deploys a fresh copy of the contract
and runs the whole flow with throwaway accounts funded by friendbot. It needs no keys
and no Docker. On a local chain the same flow takes under a minute.

## Who it's for

- **Hardware teams and open-source silicon projects** that want to pay for a fix only
  when it passes tests the solver could not see, so nobody gets paid for a patch that
  was tuned to the public test.
- **Course staff and contest organizers** who grade RTL with testbenches and want the
  payout or prize to follow the result automatically.
- **Solvers**, who get a contract that cannot take the money back before the deadline
  and that pays them directly once the attestors agree.
- **Teams paying contractors or coding agents for RTL changes**, where "the change passes
  our regression that you could not see" is the natural acceptance test.

To use it with your own spec, testbench and attestors, see
[docs/INTEGRATE.md](docs/INTEGRATE.md): five steps with stellar-cli and the attestor tool,
also run end to end by `scripts/cli_walkthrough.sh`.

The three example bounties show why the hidden testbench matters: each `buggy.v`
passes its public testbench and fails the hidden one.

| Bounty | Bug in `buggy.v` |
|---|---|
| `fifo` | `full` asserts at 3 entries instead of 4 |
| `crc8` | polynomial 0x05 instead of 0x07 |
| `uart_rx` | top data bit always 0 |

## How it works

```
 funder                         contract (Soroban)                       solver
   |  post_bounty(token, amount,        |                                   |
   |   spec_hash, tb_commit,            |                                   |
   |   attestor keys, k, deadline) ---->| locks the reward                  |
   |                                    |                                   |
   |              attestors (n)         |                                   |
   |   hidden tb ------>  run iverilog on the solver's RTL  <------- RTL ----|
   |                      sign PASS/FAIL over                               |
   |                      (contract, bounty, solver, rtl_hash,              |
   |                       verdict, tb_commit)  ------ signatures --------> |
   |                                    |<------ claim(k PASS signatures) --|
   |                                    | ed25519_verify each (+ ML-DSA-44  |
   |                                    | if hybrid), pays solver           |
   |  reveal_testbench(tb) ------------>| sha256(tb) == tb_commit, event    |
   |                                    |                                   |
 anyone: re-run tb against the paid RTL and compare with the signed verdict
```

Contract functions (`contracts/passgate/src/lib.rs`):

| Function | Who | What it does |
|---|---|---|
| `post_bounty` | funder (auth) | moves `amount` of any SAC token into the contract; stores spec hash, testbench commitment, up to 10 attestor ed25519 keys, optionally one ML-DSA-44 key per attestor, threshold `k`, deadline |
| `claim` | anyone | needs `k` distinct attestor signatures over the PASS message for this solver and `rtl_hash` (on a hybrid bounty, ed25519 and ML-DSA-44 from each); pays the solver, marks the bounty Paid |
| `refund` | anyone | after the deadline, returns an unclaimed reward to the funder |
| `reveal_testbench` | anyone | after the bounty closes; accepted only if `sha256(testbench) == tb_commit`; emits the testbench in an event |
| `get_bounty`, `bounty_count`, `attestation_message` | read | state, and the exact bytes attestors sign |

The signed message is `"PASSGATE/v1" || contract address || bounty_id || solver address
|| rtl_hash || verdict || tb_commit` (168 bytes for an account solver). Binding the
contract, the bounty, the solver and the testbench commitment means a signature cannot
be replayed on another contract or bounty, or redirected to someone who copied the RTL.
The Rust contract and the Python attestor are checked against the same byte vector
(`attestor/tests/message_vector.hex`), and the demo compares them again on-chain.

### Hybrid post-quantum bounties

Bounties can stay open for weeks and attestation records are kept as public evidence, so
a funder may not want the payout to rest on ed25519 alone. If `post_bounty` gets one
ML-DSA-44 public key per attestor, `claim` requires every counted attestation to carry
an ML-DSA-44 signature over the same message, from the same attestor, and verifies it
with the Soroban host's `ml_dsa_44_verify`. A forger would have to break both schemes.
Ed25519-only bounties are unchanged and cost the same as before.

In the contract tests a 2-of-3 hybrid claim (two ed25519 and two ML-DSA-44 checks) uses
about 5 million CPU instructions, well under the 100 million per-transaction limit.
The attestor tool signs with `cryptography` (OpenSSL's ML-DSA); the contract tests sign
with the Rust `ml-dsa` crate, and a test checks that both derive the same key from the
same seed.

There is no admin and no upgrade path. Each funder picks the attestors and threshold for
their own bounty.

## Web viewer

`web/` is a static, read-only page that shows every bounty of a PassGate contract:
status, amount, k-of-n, whether it is hybrid post-quantum, deadline, whether the hidden
testbench was revealed, and, per bounty, the hashes, attestor keys, solver and how long
the entry stays in storage. It also shows the contract's code hash and whether it equals
the SHA-256 of `dist/passgate.wasm`.

- It has no keys and sends only `getLedgerEntries` requests to the RPC you choose, so it
  cannot change anything on chain. It has no dependencies: `web/passgate-reader.js`
  decodes the XDR itself.
- `make web` serves it at http://localhost:8080/. It opens on testnet with the recorded
  contract; `?network=local&contract=C...` reads a local chain and `&bounty=N` opens one
  bounty. It is not hosted anywhere.
- `make web-check` reads every bounty with the page's reader and with the CLI (which
  simulates `get_bounty` through stellar-sdk) and compares all 14 fields. On the local
  chain they agree ([`runs/local-web-check.txt`](runs/local-web-check.txt)); `node --test
  web/test/reader.test.mjs` checks the decoder offline against recorded RPC answers.

![Web viewer reading the local chain, hybrid bounty #2 opened](docs/img/web-viewer-local.png)

The screenshot is from the local chain. Testnet verification summary: ![testnet summary](docs/img/testnet-summary.png)

## How to run

Requirements: Ubuntu or WSL with Python 3.10+ and Icarus Verilog. `scripts/setup_wsl.sh`
installs both and creates `.venv`. Add `--dev` to also install Rust, `rustfmt`, `clippy`,
the `wasm32v1-none` target and `stellar-cli` 30.0.1 for rebuilding the contract.

| Command | Needs | What it does |
|---|---|---|
| `make test` | Rust + Python (+ Node) | `cargo fmt --check`, `clippy -D warnings`, 46 contract tests, ruff, 47 Python tests, 6 web viewer tests if Node is installed |
| `make demo-testnet` | Python | full flow on testnet with fresh friendbot accounts; prints contract ID, hashes, links |
| `make verify` | Python | read-only check of the recorded testnet deployment (above) |
| `make local-up`, `make demo`, `make verify-local` | Docker | the same flow on a local `stellar/quickstart` chain |
| `make test-e2e` | Docker | the end-to-end test against `make local-up` |
| `make web` | Python | serve the read-only web viewer at http://localhost:8080/ |
| `make web-check NETWORK=local` | Python + Node 18+ | check the viewer reads the same 14 fields as the CLI for every bounty |
| `make build`, `make wasm-check` | stellar-cli | rebuild `dist/passgate.wasm`; check the rebuild is byte-identical |
| `scripts/testnet_demo.sh --network testnet` | Python | the recorded run: demo, then verify, saved to `runs/` and `deployments/` |
| `scripts/cli_walkthrough.sh --network testnet` | stellar-cli + Python | the same flow as a funder, attestors and solver would run it by hand ([docs/INTEGRATE.md](docs/INTEGRATE.md)) |

Environment variables (none of them are secrets):

- `PASSGATE_RPC_URL`: use another Soroban RPC endpoint for the chosen network.
- `PY`: use your own Python instead of `.venv/bin/python`, for example `make verify PY=python3`.

The attestor also has its own command line. `attest` reads the attestor's secret seed
from `PASSGATE_ATTESTOR_SECRET`, and for hybrid bounties a 32-byte ML-DSA-44 seed (hex)
from `PASSGATE_ATTESTOR_PQ_SEED`; `pq-pubkey` prints the matching public key to give to
funders. Keep both seeds out of the repo (`.gitignore` blocks `.env`, `*.key`,
`.stellar/`).

```bash
export PYTHONPATH=attestor:cli
python -m passgate_attestor run --rtl examples/fifo/solutions/fixed.v --tb examples/fifo/hidden_tb.v
python -m passgate_attestor reverify attestation.json --rtl dut.v --tb revealed_tb.v
```

## What's real and what's mocked

Real:

- The contract is deployed and called on testnet (see the recorded run). Payments are
  real token transfers through the native XLM Stellar Asset Contract.
- Every claim is checked on-chain with `ed25519_verify` against the keys stored in the
  bounty, and the threshold is enforced on-chain. On the hybrid `uart_rx` bounty the
  ML-DSA-44 signatures are checked on-chain too, with `ml_dsa_44_verify`.
- Every verdict comes from actually running Icarus Verilog 12 on the RTL and testbench.
- `reveal_testbench` checks the hash on-chain, and `make verify` re-runs the simulation.
- The rejected claims in the demo are rejected by the contract in simulation: FAIL
  signatures do not verify for a PASS message, one PASS signature is below a 2-of-3
  threshold, a hybrid claim with only ed25519 signatures or with one ML-DSA-44 signature
  altered by a single bit fails, and a refund before the deadline is refused.

Tested beyond the happy path:

- 46 contract tests, including a randomized test that runs 48 seeds of 60 random
  posts, claims (some with forged, duplicated or misdirected signatures), refunds,
  reveals and clock jumps, and after every step checks that the contract holds exactly
  the sum of open bounties and that every balance matches a simple model. Four
  deliberately broken versions of the contract were each caught by it
  ([`runs/invariant-mutants.txt`](runs/invariant-mutants.txt)).

Simplified for the demo:

- **All three attestors run inside the demo process**, with keys generated for that run.
  In real use each attestor is a separate operator with its own key and its own copy of
  the hidden testbench. There is no network service that carries RTL from solvers to
  attestors yet; that hand-off happens in-process.
- **All three attestors use the same simulator** (Icarus Verilog). The k-of-n threshold
  protects against a single dishonest or faulty attestor, not against a simulator bug.
- **The hidden testbenches are in this repo** so the demo is reproducible. In real use
  the funder shares them only with the attestors until `reveal_testbench`.
- The refund demo uses a 20-second deadline; the example bounties use 7 days.
- The demo pays in testnet XLM. Any SAC token (USDC included) uses the same interface,
  but only XLM was run.

Not done: a web front end for posting and claiming (the web viewer only reads; posting
and claiming are CLI only), coverage-guided fuzzing, and a security audit. The contract
has not been audited; do not use it with real funds.

## Trust model

The contract verifies signatures, not simulations. Paying the right person therefore
rests on two things:

1. **At least `k` of the `n` attestors are honest.** Fewer than `k` dishonest attestors
   cannot release the money, and the funder chooses who the attestors are.
2. **Anyone can audit afterwards.** Once the testbench is revealed, a wrong PASS is
   provable by anyone who has the RTL and iverilog: the RTL hash, the testbench and the
   signatures are all public on-chain. The RTL itself is not on-chain; it comes from the
   solver or the funder (in the demo it is in this repo).

The solver trusts that the funder's testbench matches the spec; the commitment stops the
funder from changing it after the bounty is posted. The funder cannot cancel early:
refunds open only after the deadline. Guarantees are summarized in
[SECURITY.md](SECURITY.md); the threat model, what each threat is tested by, 12 known
limits, and the three problems a second review found and fixed (with tests) are in
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

## Repository layout

```
contracts/passgate/   Soroban contract (soroban-sdk 30), 46 unit and randomized tests
dist/passgate.wasm    the built contract the demos deploy
attestor/             iverilog sandbox, attestation signing, CLI, tests
cli/                  demo, read-only verify, chain client, tests
examples/             three RTL bounties: spec, public tb, hidden tb, buggy and fixed RTL
scripts/              setup_wsl.sh, testnet_demo.sh, cli_walkthrough.sh, web_check.py, wait_local.py
web/                  read-only bounty viewer (static page, no dependencies) and its tests
docs/                 INTEGRATE.md (use it with stellar-cli), SECURITY-REVIEW.md (threat model)
runs/                 recorded outputs (local-chain runs are named local-*)
deployments/          contract IDs per network
```

## License

MIT, see [LICENSE](LICENSE).
