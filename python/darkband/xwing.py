"""Darkband suite 2 key encapsulation, pinned to X-Wing draft revision 11."""

from hashlib import sha3_256, shake_256
from secrets import token_bytes
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

XWING_SUITE = 2

_SEED_SIZE = 32
_MLKEM_PUBLIC_KEY_SIZE = 1184
_MLKEM_CIPHERTEXT_SIZE = 1088
_X25519_PUBLIC_KEY_SIZE = 32
_XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
XWING_PUBLIC_KEY_SIZE = _MLKEM_PUBLIC_KEY_SIZE + _X25519_PUBLIC_KEY_SIZE


class XWingKeyPair(NamedTuple):
    private_seed: bytes
    public_key: bytes


class XWingEncapsulation(NamedTuple):
    shared_secret: bytes
    ciphertext: bytes


def _require_suite(suite: int) -> None:
    if type(suite) is not int or suite != XWING_SUITE:
        raise ValueError(f"Darkband requires X-Wing suite {XWING_SUITE}")


def _require_size(value: bytes, size: int, field: str) -> None:
    if type(value) is not bytes or len(value) != size:
        raise ValueError(f"X-Wing {field} must be {size} bytes")


def _expand_seed(seed: bytes) -> tuple[MLKEM768PrivateKey, X25519PrivateKey]:
    _require_size(seed, _SEED_SIZE, "private seed")
    expanded = shake_256(seed).digest(96)
    return (
        MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
        X25519PrivateKey.from_private_bytes(expanded[64:]),
    )


def _combine(
    mlkem_secret: bytes,
    x25519_secret: bytes,
    ephemeral_public: bytes,
    recipient_public: bytes,
) -> bytes:
    return sha3_256(
        mlkem_secret + x25519_secret + ephemeral_public + recipient_public + _XWING_LABEL
    ).digest()


def generate_keypair(suite: int, *, seed: bytes | None = None) -> XWingKeyPair:
    """Return (private_seed, public_key), using a fresh private seed by default."""
    _require_suite(suite)
    if seed is None:
        seed = token_bytes(_SEED_SIZE)
    mlkem_key, x25519_key = _expand_seed(seed)
    mlkem_public = mlkem_key.public_key().public_bytes_raw()
    x25519_public = x25519_key.public_key().public_bytes_raw()
    return XWingKeyPair(seed, mlkem_public + x25519_public)


# X25519 exchange rejects low-order points in both directions per Darkband policy.
def encapsulate(suite: int, public_key: bytes) -> XWingEncapsulation:
    """Encapsulate to a verified prekey and return (shared_secret, ciphertext)."""
    _require_suite(suite)
    _require_size(public_key, XWING_PUBLIC_KEY_SIZE, "public key")
    mlkem_public = MLKEM768PublicKey.from_public_bytes(public_key[:_MLKEM_PUBLIC_KEY_SIZE])
    recipient_public = public_key[_MLKEM_PUBLIC_KEY_SIZE:]
    ephemeral_key = X25519PrivateKey.generate()
    ephemeral_public = ephemeral_key.public_key().public_bytes_raw()
    x25519_secret = ephemeral_key.exchange(X25519PublicKey.from_public_bytes(recipient_public))
    mlkem_secret, mlkem_ciphertext = mlkem_public.encapsulate()
    return XWingEncapsulation(
        _combine(mlkem_secret, x25519_secret, ephemeral_public, recipient_public),
        mlkem_ciphertext + ephemeral_public,
    )


def decapsulate(suite: int, ciphertext: bytes, private_seed: bytes) -> bytes:
    """Recover the shared secret. Confirm it through session authentication."""
    _require_suite(suite)
    _require_size(ciphertext, _MLKEM_CIPHERTEXT_SIZE + _X25519_PUBLIC_KEY_SIZE, "ciphertext")
    mlkem_key, x25519_key = _expand_seed(private_seed)
    ephemeral_public = ciphertext[_MLKEM_CIPHERTEXT_SIZE:]
    x25519_secret = x25519_key.exchange(X25519PublicKey.from_public_bytes(ephemeral_public))
    mlkem_secret = mlkem_key.decapsulate(ciphertext[:_MLKEM_CIPHERTEXT_SIZE])
    recipient_public = x25519_key.public_key().public_bytes_raw()
    return _combine(mlkem_secret, x25519_secret, ephemeral_public, recipient_public)
