"""ML-DSA-44 (FIPS 204) keys for hybrid attestations.

A hybrid bounty stores one ML-DSA-44 public key per attestor next to the
ed25519 key. The attestor then signs the same 168-byte message with both
keys, and the contract checks both with `ed25519_verify` and
`ml_dsa_44_verify` (pure ML-DSA, empty context).

Keys are made from a 32-byte seed, like `MLDSA44PrivateKey.from_seed_bytes`
in `cryptography` and `SigningKey::from_seed` in the Rust `ml-dsa` crate, so
the same seed gives the same key in both.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
)

PUBLIC_KEY_BYTES = 1312
SIGNATURE_BYTES = 2420


class PqKey:
    """An attestor's ML-DSA-44 signing key."""

    def __init__(self, key: MLDSA44PrivateKey):
        self._key = key

    @classmethod
    def from_seed(cls, seed: bytes) -> PqKey:
        if len(seed) != 32:
            raise ValueError("ML-DSA-44 seed must be 32 bytes")
        return cls(MLDSA44PrivateKey.from_seed_bytes(seed))

    @classmethod
    def generate(cls) -> PqKey:
        return cls(MLDSA44PrivateKey.generate())

    def public_key(self) -> bytes:
        return self._key.public_key().public_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        MLDSA44PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature:
        return False
    return True
