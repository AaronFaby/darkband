"""Darkband identity signatures using pure ML-DSA-65."""

from secrets import token_bytes
from typing import NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

MLDSA_SIGNATURE_SIZE = 3309

_SEED_SIZE = 32
_PUBLIC_KEY_SIZE = 1952
_CONTEXTS = frozenset({
    "asm/v1/envelope",
    "asm/v1/request",
    "asm/v1/cert",
    "asm/v1/directory",
    "asm/v1/directory-refresh",
    "asm/v1/prekey",
    "asm/v1/membership",
    "asm/v1/revocation",
    "asm/v1/revoke-instruction",
    "asm/v1/session-ack",
    "asm/v1/session-reset",
    "asm/v1/room-invite",
    "asm/v1/enroll",
    "asm/v1/enrollment-grant",
})


class SigningKeyPair(NamedTuple):
    private_seed: bytes
    public_key: bytes


def _encode_context(context: str) -> bytes:
    if type(context) is not str or context not in _CONTEXTS:
        raise ValueError("Unsupported Darkband signature context")
    return context.encode("ascii")


def _private_key(seed: bytes) -> MLDSA65PrivateKey:
    if type(seed) is not bytes or len(seed) != _SEED_SIZE:
        raise ValueError("ML-DSA-65 private seed must be 32 bytes")
    return MLDSA65PrivateKey.from_seed_bytes(seed)


def generate_signing_keypair(seed: bytes | None = None) -> SigningKeyPair:
    """Derive a signing keypair from a seed, using a fresh seed by default."""
    if seed is None:
        seed = token_bytes(_SEED_SIZE)
    public_key = _private_key(seed).public_key().public_bytes_raw()
    return SigningKeyPair(seed, public_key)


def sign(context: str, message: bytes, private_seed: bytes) -> bytes:
    """Sign the message bytes under a Darkband signature context."""
    context_bytes = _encode_context(context)
    if type(message) is not bytes:
        raise ValueError("ML-DSA-65 message must be bytes")
    return _private_key(private_seed).sign(message, context_bytes)


def verify(context: str, message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Validate a signature under the supplied Darkband signature context."""
    context_bytes = _encode_context(context)
    if (
        type(message) is not bytes
        or type(signature) is not bytes or len(signature) != MLDSA_SIGNATURE_SIZE
        or type(public_key) is not bytes or len(public_key) != _PUBLIC_KEY_SIZE
    ):
        return False
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, context_bytes)
    except (InvalidSignature, ValueError):
        return False
    return True
