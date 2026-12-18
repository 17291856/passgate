# AGENTS.md

Build and test notes for coding agents working in this repository. The same commands
are in the README.

## Layout

- `contracts/passgate/`: Soroban contract (Rust, soroban-sdk 30.0.0). Tests in `src/test.rs`
  (including hybrid ML-DSA-44 tests) and a randomized model test in `src/invariants.rs`.
- `dist/passgate.wasm`: built contract used by the demos. Rebuild with `make build`
  and check with `make wasm-check` when the contract changes.
- `attestor/passgate_attestor/`: iverilog sandbox (`sandbox.py`), signed message layout
  (`message.py`), attestation signing (`signing.py`), ML-DSA-44 keys (`pq.py`), CLI
  (`__main__.py`).
- `cli/passgate_cli/`: chain client (`chain.py`, `client.py`), demo (`demo.py`),
  read-only verification (`verify.py`).
- `examples/`: RTL bounties used by the demo and the tests.
- `web/`: read-only bounty viewer. `passgate-reader.js` reads ledger entries and decodes
  XDR with no dependencies; `app.js` renders with `textContent` only. Tests in `web/test/`.

## Commands

```bash
scripts/setup_wsl.sh --dev      # Ubuntu/WSL: iverilog, .venv, Rust, wasm target, stellar-cli
make test                       # fmt, clippy -D warnings, cargo test, ruff, pytest
make local-up && make test-e2e  # end-to-end on a local quickstart chain (Docker)
make demo-testnet               # full flow on testnet with throwaway accounts
make verify                     # read-only check of deployments/testnet.json
make web                        # serve web/ at http://localhost:8080
make web-check NETWORK=local    # viewer vs CLI, every field of every bounty (Node 18+)
```

Python modules need `PYTHONPATH=attestor:cli` (the Makefile sets it).

## Rules for changes

- The signed message layout is shared by `contracts/passgate/src/lib.rs` (`build_message`)
  and `attestor/passgate_attestor/message.py`. Change both together and regenerate
  `attestor/tests/message_vector.hex`; both test suites check it.
- Never commit secret keys. Scripts must print only public keys, contract IDs and hashes.
- Testnet IDs in the README and `deployments/testnet.json` come only from a real
  `scripts/testnet_demo.sh --network testnet` run. Local-chain output stays in
  `runs/local-*` and `deployments/local.json`.
- The `Attestation` struct and `post_bounty` arguments are encoded by hand in
  `cli/passgate_cli/client.py`. Struct fields go in alphabetical order; keep the client in
  step with `lib.rs` and rerun `make test-e2e`.
- `web/passgate-reader.js` hard-codes the storage layout of `lib.rs` (`DataKey::NextId` in
  instance storage, `DataKey::Bounty(id)` persistent) and the `Bounty` field names. If either
  changes, update the reader, re-record `web/test/local-entries.json` and rerun `make web-check`.
- `web/app.js` has the testnet contract ID as `TESTNET_CONTRACT`; it comes from the same
  recorded testnet run as the README.
