"""End-to-end demo: deploy PassGate, post the example bounties, run the attestors,
claim, refund and reveal. Works on a local quickstart chain or on testnet.

The uart_rx bounty is hybrid: its attestors also hold ML-DSA-44 (post-quantum)
keys, and the contract needs both signatures from each attestor.

Every account is generated fresh for the run. Only public keys, hashes and
links are printed or written; secret keys stay in memory and are discarded.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from passgate_attestor.message import VERDICT_PASS, build_message, sha256
from passgate_attestor.pq import PqKey
from passgate_attestor.sandbox import simulator_version
from passgate_attestor.signing import attest
from stellar_sdk import Keypair

from .chain import Chain, ContractError, network
from .client import PassGate, Signature

ROOT = Path(__file__).resolve().parents[2]
WASM = ROOT / "dist" / "passgate.wasm"
STROOPS = 10_000_000
REWARD = 50 * STROOPS  # 50 XLM per example bounty
SMALL = 5 * STROOPS  # 5 XLM for the refund demo
THRESHOLD = 2
HYBRID = {"uart_rx"}  # bounties that also require ML-DSA-44 signatures


def _read(rel: str) -> bytes:
    return (ROOT / rel).read_bytes()


class Log:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, msg: str = "") -> None:
        print(msg, flush=True)
        self.lines.append(msg)


def _hybrid_rejections(gate, solver, bid, rtl_hash, sigs, name, log, step) -> None:
    """On a hybrid bounty, valid ed25519 signatures alone must not pay, and
    neither may a broken ML-DSA-44 signature."""
    ed_only = [Signature(s.index, s.ed25519) for s in sigs]
    broken = bytearray(sigs[1].ml_dsa_44)
    broken[100] ^= 1
    tampered = [sigs[0], Signature(sigs[1].index, sigs[1].ed25519, bytes(broken))]
    cases = [
        ("claim_ed25519_only", "only ed25519 signatures (no ML-DSA-44)", ed_only),
        ("claim_bad_pq_signature", "one ML-DSA-44 signature altered by one bit", tampered),
    ]
    for label, what, attempt in cases:
        try:
            gate.claim(solver, bid, solver.public_key, rtl_hash, attempt)
            raise RuntimeError(f"{label} should fail")
        except ContractError as exc:
            log(f"   claim with {what} rejected: {exc}")
            step(label, example=name, bounty_id=bid, result="rejected", error=str(exc))


def run(net: str, out_dir: Path | None = None) -> dict:
    cfg = network(net)
    chain = Chain(cfg)
    log = Log()
    record: dict = {
        "network": net,
        "started_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "simulator": simulator_version(),
        "steps": [],
    }

    def step(name: str, **data) -> None:
        record["steps"].append({"step": name, **data})

    examples = json.loads(_read("examples/bounties.json"))

    log(f"== PassGate demo on {net} ({cfg.rpc_url}) ==")
    funder, solver = Keypair.random(), Keypair.random()
    attestors = [Keypair.random() for _ in range(3)]
    pq_keys = [PqKey.generate() for _ in attestors]
    pq_pubs = [k.public_key() for k in pq_keys]
    log(f"funder   {funder.public_key}")
    log(f"solver   {solver.public_key}")
    for i, a in enumerate(attestors):
        log(
            f"attestor[{i}] ed25519 {a.raw_public_key().hex()}  "
            f"ML-DSA-44 key sha256 {sha256(pq_pubs[i]).hex()[:16]}.."
        )
    record["accounts"] = {
        "funder": funder.public_key,
        "solver": solver.public_key,
        "attestors": [a.raw_public_key().hex() for a in attestors],
        "pq_attestors": [k.hex() for k in pq_pubs],
        "threshold": THRESHOLD,
    }

    log("\n-- fund accounts with friendbot")
    chain.fund(funder.public_key)
    chain.fund(solver.public_key)

    log("-- upload committed wasm and deploy")
    wasm = WASM.read_bytes()
    wasm_hash = sha256(wasm).hex()
    uploaded = chain.upload_wasm(funder, wasm)
    if uploaded != wasm_hash:
        raise RuntimeError("uploaded wasm hash differs from dist/passgate.wasm")
    created = chain.create_contract(funder, wasm_hash)
    cid = created.value
    gate = PassGate(chain, cid)
    token = chain.native_token(funder)
    log(f"wasm sha256 {wasm_hash}")
    log(f"contract    {cid}")
    log(f"            {chain.contract_link(cid)}")
    log(f"XLM token   {token}")
    record.update(contract_id=cid, wasm_sha256=wasm_hash, token=token)
    step("deploy", tx=created.hash, link=chain.tx_link(created.hash))

    bounties = {}
    now = chain.latest_ledger_time()
    for name, ex in examples.items():
        spec_hash = sha256(_read(ex["spec"]))
        hidden = _read(ex["hidden_tb"])
        tb_commit = sha256(hidden)
        hybrid = name in HYBRID
        res = gate.post_bounty(
            funder,
            token,
            REWARD,
            spec_hash,
            tb_commit,
            [a.raw_public_key() for a in attestors],
            THRESHOLD,
            now + 7 * 24 * 3600,
            pq_attestors=pq_pubs if hybrid else None,
        )
        bid = int(res.value)
        bounties[name] = bid
        kind_note = " (hybrid: ed25519 + ML-DSA-44)" if hybrid else ""
        log(f"\n-- posted bounty #{bid} '{name}'{kind_note}: {REWARD // STROOPS} XLM locked")
        log(f"   tb_commit {tb_commit.hex()}  tx {chain.tx_link(res.hash)}")
        step(
            "post_bounty",
            example=name,
            bounty_id=bid,
            spec_sha256=spec_hash.hex(),
            tb_commit=tb_commit.hex(),
            post_quantum=hybrid,
            tx=res.hash,
            link=chain.tx_link(res.hash),
        )

    first = next(iter(bounties.values()))
    msg_chain = gate.attestation_message(
        funder.public_key, first, solver.public_key, b"\x11" * 32, VERDICT_PASS
    )
    b0 = gate.get_bounty(funder.public_key, first)
    msg_local = build_message(
        cid, first, solver.public_key, b"\x11" * 32, VERDICT_PASS, bytes.fromhex(b0.tb_commit)
    )
    if bytes(msg_chain) != msg_local:
        raise RuntimeError("attestation message differs between contract and attestor")
    log(
        "\n-- attestation message: contract and attestor agree byte for byte "
        f"({len(msg_local)} bytes)"
    )
    step("message_check", bytes=len(msg_local), match=True)

    for name, bid in bounties.items():
        ex = examples[name]
        hidden = _read(ex["hidden_tb"])
        hybrid = name in HYBRID
        log(f"\n== bounty #{bid} {name}" + (" (hybrid)" if hybrid else ""))
        for kind in ("buggy", "fixed"):
            rtl = _read(ex["solutions"][kind])
            atts = [
                attest(
                    a,
                    cid,
                    bid,
                    solver.public_key,
                    rtl,
                    hidden,
                    sha256(hidden),
                    pq_key=pq_keys[i] if hybrid else None,
                )
                for i, a in enumerate(attestors)
            ]
            verdicts = [a.verdict for a in atts]
            log(f"   {kind}.v  rtl {sha256(rtl).hex()[:16]}..  attestors: {verdicts}")
            sigs = [
                Signature(
                    i,
                    bytes.fromhex(a.signature),
                    bytes.fromhex(a.pq_signature) if a.pq_signature else None,
                )
                for i, a in enumerate(atts)
            ][:THRESHOLD]
            entry = {
                "example": name,
                "bounty_id": bid,
                "solution": kind,
                "rtl_sha256": sha256(rtl).hex(),
                "verdicts": verdicts,
                "reasons": [a.reason for a in atts],
                "attestations": [json.loads(a.to_json()) for a in atts],
            }
            if kind == "fixed":
                # One PASS signature is not enough for a 2-of-3 bounty.
                try:
                    gate.claim(solver, bid, solver.public_key, sha256(rtl), sigs[:1])
                    raise RuntimeError("claim with one signature should fail")
                except ContractError as exc:
                    log(f"   claim with only 1 of {THRESHOLD} PASS signatures rejected: {exc}")
                    step(
                        "claim_one_signature",
                        example=name,
                        bounty_id=bid,
                        result="rejected",
                        error=str(exc),
                    )
            if kind == "fixed" and hybrid:
                _hybrid_rejections(gate, solver, bid, sha256(rtl), sigs, name, log, step)
            try:
                before = chain.balance(funder.public_key, token, solver.public_key)
                res = gate.claim(solver, bid, solver.public_key, sha256(rtl), sigs)
            except ContractError as exc:
                log(
                    f"   claim with {kind}.v rejected (attestors signed FAIL, contract "
                    f"checks a PASS message): {exc}"
                )
                entry.update(claim="rejected", error=str(exc))
                step("claim", **entry)
                continue
            after = chain.balance(funder.public_key, token, solver.public_key)
            log(
                f"   claim with {kind}.v PAID: {REWARD // STROOPS} XLM to solver "
                f"(balance +{(after - before) / STROOPS:.4f} after its own tx fee)"
            )
            log(f"   tx {chain.tx_link(res.hash)}")
            entry.update(
                claim="paid",
                tx=res.hash,
                link=chain.tx_link(res.hash),
                solver_balance_delta=after - before,
            )
            step("claim", **entry)

        b = gate.get_bounty(funder.public_key, bid)
        res = gate.reveal_testbench(funder, bid, hidden)
        log(f"   status {b.status}; hidden testbench revealed, tx {chain.tx_link(res.hash)}")
        step(
            "reveal_testbench",
            example=name,
            bounty_id=bid,
            tx=res.hash,
            link=chain.tx_link(res.hash),
        )

    # Refund path: a bounty nobody solves before its deadline.
    log("\n== refund path")
    ex = examples["crc8"]
    hidden = _read(ex["hidden_tb"])
    wait_s = 20
    now = chain.latest_ledger_time()
    res = gate.post_bounty(
        funder,
        token,
        SMALL,
        sha256(_read(ex["spec"])),
        sha256(hidden),
        [a.raw_public_key() for a in attestors],
        THRESHOLD,
        now + wait_s,
    )
    rid = int(res.value)
    log(f"   posted bounty #{rid}: {SMALL // STROOPS} XLM, deadline in {wait_s}s")
    step(
        "post_bounty",
        example="crc8 (refund demo)",
        bounty_id=rid,
        tx=res.hash,
        link=chain.tx_link(res.hash),
    )
    try:
        gate.refund(funder, rid)
        raise RuntimeError("refund before deadline should fail")
    except ContractError as exc:
        log(f"   refund before deadline rejected: {exc}")
        step("refund_early", bounty_id=rid, result="rejected", error=str(exc))
    while chain.latest_ledger_time() <= now + wait_s:
        time.sleep(2)
    before = chain.balance(funder.public_key, token, funder.public_key)
    res = gate.refund(solver, rid)  # anyone may trigger it; funds go to the funder
    after = chain.balance(funder.public_key, token, funder.public_key)
    log(
        f"   refund after deadline (sent by solver account): "
        f"funder +{(after - before) / STROOPS} XLM"
    )
    log(f"   tx {chain.tx_link(res.hash)}")
    step(
        "refund",
        bounty_id=rid,
        tx=res.hash,
        link=chain.tx_link(res.hash),
        funder_balance_delta=after - before,
    )

    summary = {n: gate.get_bounty(funder.public_key, b).status for n, b in bounties.items()}
    summary["refund-demo"] = gate.get_bounty(funder.public_key, rid).status
    log(f"\n== final status: {summary}")
    record["bounties"] = bounties
    record["refund_bounty"] = rid
    record["final_status"] = summary
    record["finished_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{net}-demo.json").write_text(json.dumps(record, indent=2) + "\n")
        (out_dir / f"{net}-demo.txt").write_text("\n".join(log.lines) + "\n")
        dep = {
            "network": net,
            "contract_id": cid,
            "wasm_sha256": wasm_hash,
            "token": token,
            "reader": funder.public_key,
            "solver": solver.public_key,
            "attestors": record["accounts"]["attestors"],
            "threshold": THRESHOLD,
            "hybrid_bounties": sorted(HYBRID),
            "bounties": bounties,
            "refund_bounty": rid,
            "run_file": f"runs/{net}-demo.json",
        }
        (ROOT / "deployments").mkdir(exist_ok=True)
        (ROOT / "deployments" / f"{net}.json").write_text(json.dumps(dep, indent=2) + "\n")
    return record
