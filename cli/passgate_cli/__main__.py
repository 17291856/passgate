"""passgate: command line for the PassGate demo and read-only verification.

python -m passgate_cli demo   --network local|testnet
python -m passgate_cli verify --network local|testnet
python -m passgate_cli show   --network local|testnet --bounty N
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import demo, verify
from .chain import Chain, network
from .client import PassGate

ROOT = Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="passgate")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("demo", "verify", "show"):
        sp = sub.add_parser(name)
        sp.add_argument("--network", choices=["local", "testnet"], default="local")
        if name == "demo":
            sp.add_argument(
                "--record",
                action="store_true",
                help="save runs/<network>-demo.{txt,json} and deployments/<network>.json",
            )
        if name == "show":
            sp.add_argument("--bounty", type=int, required=True)
    args = p.parse_args(argv)

    if args.cmd == "demo":
        demo.run(args.network, ROOT / "runs" if args.record else None)
        return 0
    if args.cmd == "verify":
        return 0 if verify.run(args.network) else 1
    dep = json.loads((ROOT / "deployments" / f"{args.network}.json").read_text())
    gate = PassGate(Chain(network(args.network)), dep["contract_id"])
    print(json.dumps(asdict(gate.get_bounty(dep["reader"], args.bounty)), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
