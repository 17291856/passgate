"""Read-only check of a recorded deployment.

Reads deployments/<network>.json and the run record it points to, then checks,
using only public RPC reads (simulation) and the files in this repo:

1. the deployed wasm is byte-identical to dist/passgate.wasm;
2. each bounty's spec hash and testbench commitment match the repo's files;
3. each paid bounty's rtl_hash is the repo's fixed solution, and the buggy one
   really fails the (revealed) hidden testbench while the fixed one passes;
4. the recorded attestation signatures verify against the attestor keys stored
   on-chain, over the message the contract itself builds; for a hybrid bounty
   that means both the ed25519 and the ML-DSA-44 signature of each attestor.

Nothing is signed or sent.
"""

from __future__ import annotations

import json
from pathlib import Path

from passgate_attestor import pq
from passgate_attestor.message import VERDICT_FAIL, VERDICT_PASS, sha256
from passgate_attestor.sandbox import run_testbench
from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from .chain import Chain, network
from .client import PassGate

ROOT = Path(__file__).resolve().parents[2]


def run(net: str) -> bool:
    dep_path = ROOT / "deployments" / f"{net}.json"
    if not dep_path.exists():
        print(f"no {dep_path.relative_to(ROOT)}; run the demo on {net} first")
        return False
    dep = json.loads(dep_path.read_text())
    if "[[FILL" in json.dumps(dep):
        print(f"{dep_path.relative_to(ROOT)} still has [[FILL]] placeholders")
        return False
    record = json.loads((ROOT / dep["run_file"]).read_text())
    examples = json.loads((ROOT / "examples" / "bounties.json").read_text())
    chain = Chain(network(net))
    gate = PassGate(chain, dep["contract_id"])
    reader = dep["reader"]
    ok = True

    def check(cond: bool, label: str) -> None:
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'ok' if cond else 'FAIL'}] {label}")

    print(f"== verify {net}: contract {dep['contract_id']}")
    print(f"   {chain.contract_link(dep['contract_id'])}")
    deployed = chain.server.get_contract_wasm(dep["contract_id"])
    local = (ROOT / "dist" / "passgate.wasm").read_bytes()
    check(
        sha256(deployed) == sha256(local),
        f"deployed wasm == dist/passgate.wasm ({sha256(local).hex()[:16]}..)",
    )

    claims = [s for s in record["steps"] if s["step"] == "claim"]
    for name, bid in dep["bounties"].items():
        ex = examples[name]
        b = gate.get_bounty(reader, int(bid))
        hidden = (ROOT / ex["hidden_tb"]).read_bytes()
        fixed = (ROOT / ex["solutions"]["fixed"]).read_bytes()
        buggy = (ROOT / ex["solutions"]["buggy"]).read_bytes()
        print(f"-- bounty #{bid} {name}: status {b.status}")
        check(
            b.spec_hash == sha256((ROOT / ex["spec"]).read_bytes()).hex(),
            "spec hash matches SPEC.md",
        )
        check(b.tb_commit == sha256(hidden).hex(), "tb_commit matches hidden_tb.v")
        check(b.tb_revealed, "hidden testbench revealed on-chain")
        check(
            b.status == "Paid" and b.rtl_hash == sha256(fixed).hex(), "paid for solutions/fixed.v"
        )
        check(b.solver == dep["solver"], "paid to the recorded solver")
        check(run_testbench(fixed, hidden).verdict, "fixed.v passes hidden testbench here")
        check(not run_testbench(buggy, hidden).verdict, "buggy.v fails hidden testbench here")
        keys = b.attestors
        hybrid = name in dep.get("hybrid_bounties", [])
        if hybrid:
            check(
                len(b.pq_attestors) == len(keys),
                f"hybrid: {len(b.pq_attestors)} ML-DSA-44 keys stored on-chain",
            )
        for c in (c for c in claims if c["bounty_id"] == int(bid)):
            verdict = VERDICT_PASS if c["solution"] == "fixed" else VERDICT_FAIL
            msg = gate.attestation_message(
                reader,
                int(bid),
                c["attestations"][0]["solver"],
                bytes.fromhex(c["rtl_sha256"]),
                verdict,
            )
            good = 0
            for a in c["attestations"]:
                if a["attestor_pubkey"] not in keys:
                    continue
                kp = Keypair.from_raw_ed25519_public_key(bytes.fromhex(a["attestor_pubkey"]))
                try:
                    kp.verify(bytes(msg), bytes.fromhex(a["signature"]))
                except BadSignatureError:
                    continue
                if hybrid:
                    idx = keys.index(a["attestor_pubkey"])
                    if a.get("pq_pubkey") != b.pq_attestors[idx]:
                        continue
                    if not pq.verify(
                        bytes.fromhex(a["pq_pubkey"]), bytes(msg), bytes.fromhex(a["pq_signature"])
                    ):
                        continue
                good += 1
            kinds = "ed25519 + ML-DSA-44" if hybrid else "ed25519"
            check(
                good == len(c["attestations"]),
                f"{c['solution']}.v: {good}/{len(c['attestations'])} recorded "
                f"{'PASS' if verdict else 'FAIL'} attestations ({kinds}) verify on-chain keys",
            )
    rid = dep.get("refund_bounty")
    if rid is not None:
        b = gate.get_bounty(reader, int(rid))
        check(b.status == "Refunded", f"bounty #{rid} refunded after its deadline")
    print("== RESULT:", "all checks passed" if ok else "SOME CHECKS FAILED")
    return ok
