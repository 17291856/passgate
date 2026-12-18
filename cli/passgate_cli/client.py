"""Typed calls to the PassGate contract."""

from __future__ import annotations

from dataclasses import dataclass

from stellar_sdk import Keypair, scval

from .chain import Chain, TxResult

STATUS = {0: "Open", 1: "Paid", 2: "Refunded"}


@dataclass
class Bounty:
    id: int
    funder: str
    token: str
    amount: int
    spec_hash: str
    tb_commit: str
    attestors: list[str]
    pq_attestors: list[str]  # ML-DSA-44 public keys (hex); empty = ed25519 only
    threshold: int
    deadline: int
    status: str
    solver: str | None
    rtl_hash: str | None
    tb_revealed: bool

    @classmethod
    def from_native(cls, bounty_id: int, d: dict) -> Bounty:
        def addr(x):
            return x.address if x is not None else None

        return cls(
            id=bounty_id,
            funder=addr(d["funder"]),
            token=addr(d["token"]),
            amount=int(d["amount"]),
            spec_hash=d["spec_hash"].hex(),
            tb_commit=d["tb_commit"].hex(),
            attestors=[k.hex() for k in d["attestors"]],
            pq_attestors=[k.hex() for k in d.get("pq_attestors") or []],
            threshold=int(d["threshold"]),
            deadline=int(d["deadline"]),
            status=STATUS.get(int(d["status"]), str(d["status"])),
            solver=addr(d["solver"]),
            rtl_hash=d["rtl_hash"].hex() if d["rtl_hash"] is not None else None,
            tb_revealed=bool(d["tb_revealed"]),
        )


ML_DSA_44_PK = 1312
ML_DSA_44_SIG = 2420


def _bn(hex_or_bytes: str | bytes, n: int):
    raw = bytes.fromhex(hex_or_bytes) if isinstance(hex_or_bytes, str) else hex_or_bytes
    if len(raw) != n:
        raise ValueError(f"expected {n} bytes, got {len(raw)}")
    return scval.to_bytes(raw)


def _b32(hex_or_bytes: str | bytes):
    return _bn(hex_or_bytes, 32)


@dataclass
class Signature:
    """One attestor's signatures for a claim: ed25519, plus ML-DSA-44 on a
    hybrid bounty."""

    index: int
    ed25519: bytes
    ml_dsa_44: bytes | None = None

    def to_scval(self):
        pq = scval.to_void() if self.ml_dsa_44 is None else _bn(self.ml_dsa_44, ML_DSA_44_SIG)
        return scval.to_struct(
            {
                "index": scval.to_uint32(self.index),
                "pq_signature": pq,
                "signature": _bn(self.ed25519, 64),
            }
        )


class PassGate:
    def __init__(self, chain: Chain, contract_id: str):
        self.chain = chain
        self.id = contract_id

    def post_bounty(
        self,
        funder: Keypair,
        token: str,
        amount: int,
        spec_hash: bytes,
        tb_commit: bytes,
        attestors: list[bytes],
        threshold: int,
        deadline: int,
        pq_attestors: list[bytes] | None = None,
    ) -> TxResult:
        args = [
            scval.to_address(funder.public_key),
            scval.to_address(token),
            scval.to_int128(amount),
            _b32(spec_hash),
            _b32(tb_commit),
            scval.to_vec([_b32(k) for k in attestors]),
            scval.to_vec([_bn(k, ML_DSA_44_PK) for k in pq_attestors or []]),
            scval.to_uint32(threshold),
            scval.to_uint64(deadline),
        ]
        return self.chain.invoke(funder, self.id, "post_bounty", args)

    def claim(
        self,
        submitter: Keypair,
        bounty_id: int,
        solver: str,
        rtl_hash: bytes,
        signatures: list[Signature | tuple[int, bytes]],
    ) -> TxResult:
        sigs = [s if isinstance(s, Signature) else Signature(s[0], s[1]) for s in signatures]
        atts = scval.to_vec([s.to_scval() for s in sigs])
        args = [scval.to_uint64(bounty_id), scval.to_address(solver), _b32(rtl_hash), atts]
        return self.chain.invoke(submitter, self.id, "claim", args)

    def refund(self, submitter: Keypair, bounty_id: int) -> TxResult:
        return self.chain.invoke(submitter, self.id, "refund", [scval.to_uint64(bounty_id)])

    def reveal_testbench(self, submitter: Keypair, bounty_id: int, testbench: bytes) -> TxResult:
        args = [scval.to_uint64(bounty_id), scval.to_bytes(testbench)]
        return self.chain.invoke(submitter, self.id, "reveal_testbench", args)

    def get_bounty(self, reader: str, bounty_id: int) -> Bounty:
        d = self.chain.simulate(reader, self.id, "get_bounty", [scval.to_uint64(bounty_id)])
        return Bounty.from_native(bounty_id, d)

    def bounty_count(self, reader: str) -> int:
        return int(self.chain.simulate(reader, self.id, "bounty_count", []))

    def attestation_message(
        self, reader: str, bounty_id: int, solver: str, rtl_hash: bytes, verdict: int
    ) -> bytes:
        args = [
            scval.to_uint64(bounty_id),
            scval.to_address(solver),
            _b32(rtl_hash),
            scval.to_uint32(verdict),
        ]
        return self.chain.simulate(reader, self.id, "attestation_message", args)
