"""Attestation message, byte-for-byte identical to `build_message` in the contract.

Layout:
    b"PASSGATE/v1"
    || contract address as ScVal XDR
    || bounty_id as u64 big-endian
    || solver address as ScVal XDR
    || rtl_hash (32 bytes)
    || verdict (1 byte: 1 = pass, 0 = fail)
    || tb_commit (32 bytes)
"""

from __future__ import annotations

import hashlib
import struct

from stellar_sdk import scval

DOMAIN = b"PASSGATE/v1"
VERDICT_PASS = 1
VERDICT_FAIL = 0


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _address_xdr(address: str) -> bytes:
    return scval.to_address(address).to_xdr_bytes()


def build_message(
    contract_id: str,
    bounty_id: int,
    solver: str,
    rtl_hash: bytes,
    verdict: int,
    tb_commit: bytes,
) -> bytes:
    if len(rtl_hash) != 32 or len(tb_commit) != 32:
        raise ValueError("rtl_hash and tb_commit must be 32 bytes")
    if verdict not in (VERDICT_PASS, VERDICT_FAIL):
        raise ValueError("verdict must be 0 or 1")
    return b"".join(
        [
            DOMAIN,
            _address_xdr(contract_id),
            struct.pack(">Q", bounty_id),
            _address_xdr(solver),
            rtl_hash,
            bytes([verdict]),
            tb_commit,
        ]
    )
