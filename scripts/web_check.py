"""Check that the web page reads the same thing as the Python CLI.

    python scripts/web_check.py --network local|testnet

The page (web/passgate-reader.js) reads raw ledger entries and decodes the XDR
itself; the CLI simulates `get_bounty` through stellar-sdk. Two different read
paths, so agreeing on every field of every bounty is a real check of the page.
Needs Node 18+ for the page's reader. Nothing is signed or sent.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "attestor"), str(ROOT / "cli")]

from passgate_cli.chain import Chain, network  # noqa: E402
from passgate_cli.client import PassGate  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--network", choices=["local", "testnet"], default="local")
    args = p.parse_args()

    dep = json.loads((ROOT / "deployments" / f"{args.network}.json").read_text())
    if "[[FILL" in json.dumps(dep):
        print(f"deployments/{args.network}.json still has [[FILL]] placeholders")
        return 1
    cfg = network(args.network)
    page = json.loads(
        subprocess.run(
            ["node", str(ROOT / "web" / "check.mjs"), cfg.rpc_url, dep["contract_id"]],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    gate = PassGate(Chain(cfg), dep["contract_id"])
    ok = True

    def check(cond: bool, label: str) -> None:
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'ok' if cond else 'FAIL'}] {label}")

    print(f"== web reader vs CLI on {args.network}: contract {dep['contract_id']}")
    local_wasm = hashlib.sha256((ROOT / "dist" / "passgate.wasm").read_bytes()).hexdigest()
    check(page["wasm_hash"] == local_wasm, "page shows the code hash of dist/passgate.wasm")
    count = gate.bounty_count(dep["reader"])
    check(page["count"] == count, f"bounty count {page['count']} == bounty_count() {count}")
    for pb in page["bounties"]:
        cli = asdict(gate.get_bounty(dep["reader"], pb["id"]))
        cli = {k: str(v) if k in ("amount", "deadline") else v for k, v in cli.items()}
        diff = sorted(k for k in cli if cli[k] != pb.get(k))
        check(
            not diff,
            f"bounty #{pb['id']} ({cli['status']}): all {len(cli)} fields agree"
            + (f", differ: {diff}" if diff else ""),
        )
    print("== RESULT:", "all checks passed" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
