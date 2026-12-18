#!/usr/bin/env bash
# One-time setup on Ubuntu 22.04/24.04 (WSL included).
#   scripts/setup_wsl.sh          # enough for make demo-testnet, make verify and pytest
#   scripts/setup_wsl.sh --dev    # also Rust + stellar-cli, to rebuild and test the contract
set -euo pipefail
cd "$(dirname "$0")/.."
DEV=0
if [[ "${1:-}" == "--dev" ]]; then DEV=1; fi
SUDO=""
if [[ $(id -u) -ne 0 ]]; then SUDO="sudo"; fi

$SUDO apt-get update -qq
$SUDO apt-get install -y -qq git make curl iverilog python3 python3-venv python3-pip >/dev/null
make -s venv
echo "python ready: $(.venv/bin/python --version), $(iverilog -V 2>&1 | head -1)"

if [[ $DEV -eq 1 ]]; then
  $SUDO apt-get install -y -qq build-essential pkg-config libdbus-1-dev libudev-dev >/dev/null
  if ! command -v cargo >/dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
  fi
  rustup component add rustfmt clippy
  rustup target add wasm32v1-none
  command -v stellar >/dev/null || cargo install --locked stellar-cli@30.0.1
  echo "rust ready: $(cargo --version), $(stellar --version | head -1)"
fi
echo "done. next: make demo-testnet   (or: scripts/testnet_demo.sh --network testnet)"
