"""Produce and check signed attestations."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from . import pq
from .message import VERDICT_FAIL, VERDICT_PASS, build_message, sha256
from .sandbox import run_testbench


@dataclass
class Attestation:
    version: int
    contract_id: str
    bounty_id: int
    solver: str
    rtl_sha256: str
    tb_commit: str
    verdict: str  # "PASS" or "FAIL"
    reason: str
    simulator: str
    attestor_pubkey: str  # raw ed25519 key, hex
    signature: str  # hex, over build_message(...)
    # Hybrid bounties only: ML-DSA-44 key and signature over the same message.
    pq_pubkey: str = ""
    pq_signature: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    @classmethod
    def from_json(cls, text: str) -> Attestation:
        return cls(**json.loads(text))

    def message(self) -> bytes:
        return build_message(
            self.contract_id,
            self.bounty_id,
            self.solver,
            bytes.fromhex(self.rtl_sha256),
            VERDICT_PASS if self.verdict == "PASS" else VERDICT_FAIL,
            bytes.fromhex(self.tb_commit),
        )

    def verify(self) -> bool:
        """Check the ed25519 signature and, when present, the ML-DSA-44 one."""
        msg = self.message()
        kp = Keypair.from_raw_ed25519_public_key(bytes.fromhex(self.attestor_pubkey))
        try:
            kp.verify(msg, bytes.fromhex(self.signature))
        except BadSignatureError:
            return False
        if bool(self.pq_pubkey) != bool(self.pq_signature):
            return False
        if self.pq_pubkey:
            return pq.verify(bytes.fromhex(self.pq_pubkey), msg, bytes.fromhex(self.pq_signature))
        return True


def attest(
    keypair: Keypair,
    contract_id: str,
    bounty_id: int,
    solver: str,
    rtl: bytes,
    testbench: bytes,
    tb_commit: bytes | None = None,
    pq_key: pq.PqKey | None = None,
) -> Attestation:
    """Run the testbench and sign the verdict, whatever it is.

    If `tb_commit` (from the bounty on-chain) is given, refuse to attest when
    the local testbench does not match it. With `pq_key`, also sign with
    ML-DSA-44 for a hybrid bounty. Refuses a solver that is the contract itself,
    which the contract would refuse to pay (error 18).
    """
    if solver == contract_id:
        raise ValueError("solver is the PassGate contract itself; the contract refuses to pay it")
    commit = sha256(testbench)
    if tb_commit is not None and tb_commit != commit:
        raise ValueError("local testbench does not match the bounty's tb_commit")
    result = run_testbench(rtl, testbench)
    verdict = VERDICT_PASS if result.verdict else VERDICT_FAIL
    rtl_hash = sha256(rtl)
    msg = build_message(contract_id, bounty_id, solver, rtl_hash, verdict, commit)
    return Attestation(
        version=1,
        contract_id=contract_id,
        bounty_id=bounty_id,
        solver=solver,
        rtl_sha256=rtl_hash.hex(),
        tb_commit=commit.hex(),
        verdict="PASS" if result.verdict else "FAIL",
        reason=result.reason,
        simulator=result.simulator,
        attestor_pubkey=keypair.raw_public_key().hex(),
        signature=keypair.sign(msg).hex(),
        pq_pubkey=pq_key.public_key().hex() if pq_key else "",
        pq_signature=pq_key.sign(msg).hex() if pq_key else "",
    )
