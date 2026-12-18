# PassGate. Every target below was run before it was written into the README.
SHELL := /bin/bash
PY ?= .venv/bin/python
export PYTHONPATH := attestor:cli
QUICKSTART ?= stellar/quickstart:latest
# Use your own interpreter with PY=...; the venv is only created for the default.
VENV := $(if $(filter .venv/bin/python,$(PY)),venv,)

.PHONY: help venv test test-e2e build wasm-check local-up local-down demo demo-testnet verify verify-local web web-check
NETWORK ?= testnet

help:
	@echo "make venv          Python venv with stellar-sdk, pytest, ruff"
	@echo "make test          contract tests + attestor/cli tests + lint"
	@echo "make demo-testnet  full flow on Stellar testnet with throwaway accounts (no keys, no Docker)"
	@echo "make verify        read-only check of the recorded testnet deployment"
	@echo "make demo          full flow on a local quickstart chain (needs Docker, see make local-up)"
	@echo "make build         rebuild dist/passgate.wasm (needs stellar-cli)"
	@echo "make web           serve the read-only bounty viewer at http://localhost:8080"
	@echo "make web-check     check the viewer reads what the CLI reads (needs Node 18+)"

venv: .venv/.ok
.venv/.ok: requirements.txt requirements-dev.txt
	python3 -m venv .venv
	.venv/bin/pip install -q -r requirements-dev.txt
	touch $@

test: $(VENV)
	cargo fmt --all -- --check
	cargo clippy --all-targets -- -D warnings
	cargo test --quiet
	$(PY) -m ruff check attestor cli
	$(PY) -m ruff format --check attestor cli
	$(PY) -m pytest -q
	@if command -v node >/dev/null; then node --test web/test/reader.test.mjs; else echo "node not found: skipped the web viewer tests"; fi

# End-to-end test against a local chain started with `make local-up`.
test-e2e: $(VENV)
	PASSGATE_E2E=local $(PY) -m pytest -q cli/tests -k end_to_end

build:
	stellar contract build --out-dir dist
	sha256sum dist/passgate.wasm

# Rebuild into target/wasm-check and compare with the committed wasm.
wasm-check:
	mkdir -p target/wasm-check
	stellar contract build --out-dir target/wasm-check >/dev/null
	sha256sum target/wasm-check/passgate.wasm dist/passgate.wasm
	cmp target/wasm-check/passgate.wasm dist/passgate.wasm && echo "identical"

local-up:
	docker run -d --rm --name stellar-local -p 8000:8000 $(QUICKSTART) --local --enable core,horizon,rpc
	$(PY) scripts/wait_local.py

local-down:
	-docker stop stellar-local

demo: $(VENV)
	$(PY) -m passgate_cli demo --network local --record

demo-testnet: $(VENV)
	$(PY) -m passgate_cli demo --network testnet

verify: $(VENV)
	$(PY) -m passgate_cli verify --network testnet

verify-local: $(VENV)
	$(PY) -m passgate_cli verify --network local

# Read-only bounty viewer. Static files; nothing is uploaded anywhere.
web:
	@echo "open http://localhost:8080/  (local chain: http://localhost:8080/?network=local&contract=<ID from deployments/local.json>)"
	python3 -m http.server 8080 --bind 127.0.0.1 --directory web

# Compare what the viewer reads with what the CLI reads, field by field.
web-check: $(VENV)
	$(PY) scripts/web_check.py --network $(NETWORK)
