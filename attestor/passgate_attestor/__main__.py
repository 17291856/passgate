"""Command line for the PassGate attestor.

    python -m passgate_attestor run --rtl dut.v --tb hidden_tb.v
    python -m passgate_attestor attest --contract C... --bounty 0 --solver G... \
        --rtl dut.v --tb hidden_tb.v --out attestation.json
    python -m passgate_attestor verify attestation.json
    python -m passgate_attestor reverify attestation.json --rtl dut.v --tb revealed_tb.v

`attest` reads the attestor's secret seed (S...) from the environment variable
named by --secret-env (default PASSGATE_ATTESTOR_SECRET). For a hybrid
(post-quantum) bounty it also reads a 32-byte ML-DSA-44 seed, as 64 hex
characters, from the variable named by --pq-seed-env (default
PASSGATE_ATTESTOR_PQ_SEED) when that variable is set. It never prints either.
`pubkey` and `pq-pubkey` print the public keys to give to funders.
`claim-args` turns attestation files into the JSON that `stellar contract invoke
... -- claim --attestations` expects.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from stellar_sdk import Keypair

from .message import sha256
from .pq import PqKey
from .sandbox import run_testbench
from .signing import Attestation, attest


def _cmd_run(args: argparse.Namespace) -> int:
    res = run_testbench(Path(args.rtl).read_bytes(), Path(args.tb).read_bytes())
    print(f"verdict: {'PASS' if res.verdict else 'FAIL'} ({res.reason}) [{res.simulator}]")
    if args.verbose:
        print(res.log)
    return 0 if res.verdict else 1


def _cmd_attest(args: argparse.Namespace) -> int:
    secret = os.environ.get(args.secret_env)
    if not secret:
        print(f"set {args.secret_env} to the attestor's secret seed", file=sys.stderr)
        return 2
    kp = Keypair.from_secret(secret)
    pq_key = None
    pq_seed = os.environ.get(args.pq_seed_env)
    if pq_seed:
        pq_key = PqKey.from_seed(bytes.fromhex(pq_seed))
    tb = Path(args.tb).read_bytes()
    commit = bytes.fromhex(args.tb_commit) if args.tb_commit else None
    att = attest(
        kp,
        args.contract,
        args.bounty,
        args.solver,
        Path(args.rtl).read_bytes(),
        tb,
        commit,
        pq_key,
    )
    text = att.to_json()
    if args.out:
        Path(args.out).write_text(text + "\n")
    print(text)
    return 0


def _cmd_pubkey(args: argparse.Namespace) -> int:
    secret = os.environ.get(args.secret_env)
    if not secret:
        print(f"set {args.secret_env} to the attestor's secret seed", file=sys.stderr)
        return 2
    print(Keypair.from_secret(secret).raw_public_key().hex())
    return 0


def _cmd_claim_args(args: argparse.Namespace) -> int:
    """Order attestations by the bounty's attestor list and print claim JSON."""
    keys = [k.strip().lower() for k in args.attestors.split(",") if k.strip()]
    out = []
    for path in args.attestations:
        att = Attestation.from_json(Path(path).read_text())
        if att.verdict != "PASS":
            print(f"{path}: verdict is {att.verdict}, not PASS", file=sys.stderr)
            return 1
        if not att.verify():
            print(f"{path}: signature does not verify", file=sys.stderr)
            return 1
        if att.attestor_pubkey not in keys:
            print(f"{path}: attestor key is not one of --attestors", file=sys.stderr)
            return 1
        out.append(
            {
                "index": keys.index(att.attestor_pubkey),
                "pq_signature": att.pq_signature or None,
                "signature": att.signature,
            }
        )
    out.sort(key=lambda a: a["index"])
    print(json.dumps(out, separators=(",", ":")))
    return 0


def _cmd_pq_pubkey(args: argparse.Namespace) -> int:
    seed = os.environ.get(args.pq_seed_env)
    if not seed:
        print(f"set {args.pq_seed_env} to a 32-byte seed in hex", file=sys.stderr)
        return 2
    print(PqKey.from_seed(bytes.fromhex(seed)).public_key().hex())
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    att = Attestation.from_json(Path(args.attestation).read_text())
    ok = att.verify()
    print("signature OK" if ok else "signature INVALID")
    return 0 if ok else 1


def _cmd_reverify(args: argparse.Namespace) -> int:
    """Re-run the simulation for a published attestation and compare."""
    att = Attestation.from_json(Path(args.attestation).read_text())
    rtl = Path(args.rtl).read_bytes()
    tb = Path(args.tb).read_bytes()
    problems = []
    if not att.verify():
        problems.append("signature does not verify")
    if sha256(rtl).hex() != att.rtl_sha256:
        problems.append("RTL hash differs from the attested one")
    if sha256(tb).hex() != att.tb_commit:
        problems.append("testbench hash differs from the commitment")
    res = run_testbench(rtl, tb)
    mine = "PASS" if res.verdict else "FAIL"
    if mine != att.verdict:
        problems.append(f"re-run verdict {mine} differs from attested {att.verdict}")
    for p in problems:
        print(f"MISMATCH: {p}")
    if not problems:
        print(f"OK: re-run verdict {mine} matches the attestation ({res.simulator})")
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="passgate_attestor")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="simulate only, no signature")
    r.add_argument("--rtl", required=True)
    r.add_argument("--tb", required=True)
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(func=_cmd_run)

    a = sub.add_parser("attest", help="simulate and sign the verdict")
    a.add_argument("--contract", required=True)
    a.add_argument("--bounty", type=int, required=True)
    a.add_argument("--solver", required=True)
    a.add_argument("--rtl", required=True)
    a.add_argument("--tb", required=True)
    a.add_argument("--tb-commit", help="expected SHA-256 (hex) from the bounty")
    a.add_argument("--secret-env", default="PASSGATE_ATTESTOR_SECRET")
    a.add_argument("--pq-seed-env", default="PASSGATE_ATTESTOR_PQ_SEED")
    a.add_argument("--out")
    a.set_defaults(func=_cmd_attest)

    pk = sub.add_parser("pubkey", help="print the raw ed25519 public key (hex)")
    pk.add_argument("--secret-env", default="PASSGATE_ATTESTOR_SECRET")
    pk.set_defaults(func=_cmd_pubkey)

    ca = sub.add_parser("claim-args", help="build the --attestations JSON for claim")
    ca.add_argument("--attestors", required=True, help="bounty's ed25519 keys, hex, in order")
    ca.add_argument("attestations", nargs="+")
    ca.set_defaults(func=_cmd_claim_args)

    k = sub.add_parser("pq-pubkey", help="print the ML-DSA-44 public key (hex)")
    k.add_argument("--pq-seed-env", default="PASSGATE_ATTESTOR_PQ_SEED")
    k.set_defaults(func=_cmd_pq_pubkey)

    v = sub.add_parser("verify", help="check an attestation's signature")
    v.add_argument("attestation")
    v.set_defaults(func=_cmd_verify)

    rv = sub.add_parser("reverify", help="re-run a published attestation")
    rv.add_argument("attestation")
    rv.add_argument("--rtl", required=True)
    rv.add_argument("--tb", required=True)
    rv.set_defaults(func=_cmd_reverify)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
