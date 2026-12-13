"""Signed X-Wing prekeys for Darkband suite 2."""

from hashlib import sha256
from struct import Struct
from typing import NamedTuple

from .mldsa import MLDSA_SIGNATURE_SIZE, sign, verify
from .xwing import XWING_PUBLIC_KEY_SIZE, XWING_SUITE, XWingEncapsulation, encapsulate

_CONTEXT = "asm/v1/prekey"
_BODY = Struct(f">BBQQ32s{XWING_PUBLIC_KEY_SIZE}s")
_MAX_TIMESTAMP = 2**53 - 1
_MAX_FALLBACK_LIFETIME = 86400
_KIND_BY_CODE = {1: "one-time", 2: "fallback"}
_CODE_BY_KIND = {kind: code for code, kind in _KIND_BY_CODE.items()}


class PrekeyValidityError(ValueError):
    """The verified prekey is outside its validity interval."""


class VerifiedPrekey(NamedTuple):
    public_key: bytes
    key_id: bytes
    kind: str
    valid_from: int
    expires_at: int


def _require_timestamp(timestamp: int) -> None:
    if type(timestamp) is not int or not 0 <= timestamp <= _MAX_TIMESTAMP:
        raise ValueError("Prekey timestamp must be an integer from 0 to 2**53 - 1")


def _require_interval(kind: str, valid_from: int, expires_at: int) -> None:
    _require_timestamp(valid_from)
    _require_timestamp(expires_at)
    if valid_from >= expires_at:
        raise ValueError("Prekey expiry must follow its start time")
    if kind == "fallback" and expires_at - valid_from > _MAX_FALLBACK_LIFETIME:
        raise ValueError("Fallback prekey lifetime exceeds 24 hours")


def sign_prekey(
    public_key: bytes, kind: str, valid_from: int, expires_at: int, private_seed: bytes
) -> bytes:
    """Sign a suite-2 prekey and return the encoded body followed by its signature."""
    if type(public_key) is not bytes or len(public_key) != XWING_PUBLIC_KEY_SIZE:
        raise ValueError(f"X-Wing public key must be {XWING_PUBLIC_KEY_SIZE} bytes")
    if type(kind) is not str or kind not in _CODE_BY_KIND:
        raise ValueError("Unknown prekey kind")
    _require_interval(kind, valid_from, expires_at)

    body = _BODY.pack(
        XWING_SUITE, _CODE_BY_KIND[kind], valid_from, expires_at,
        sha256(public_key).digest(), public_key,
    )
    return body + sign(_CONTEXT, body, private_seed)


def verify_prekey(record: bytes, signer_public_key: bytes, now: int) -> VerifiedPrekey:
    """Verify a currently valid record using the trusted signer's public key."""
    if type(record) is not bytes or len(record) != _BODY.size + MLDSA_SIGNATURE_SIZE:
        raise ValueError("Wrong signed prekey record length or type")
    _require_timestamp(now)
    body, signature = record[:_BODY.size], record[_BODY.size:]
    suite, kind_code, valid_from, expires_at, key_id, public_key = _BODY.unpack(body)
    if suite != XWING_SUITE:
        raise ValueError(f"Darkband requires X-Wing suite {XWING_SUITE}")
    kind = _KIND_BY_CODE.get(kind_code)
    if kind is None:
        raise ValueError("Unknown prekey kind")
    _require_interval(kind, valid_from, expires_at)
    if not verify(_CONTEXT, body, signature, signer_public_key):
        raise ValueError("Invalid prekey signature")
    if key_id != sha256(public_key).digest():
        raise ValueError("Prekey ID does not match its public key")
    if not valid_from <= now < expires_at:
        raise PrekeyValidityError("Prekey is outside its validity interval")
    return VerifiedPrekey(public_key, key_id, kind, valid_from, expires_at)


def encapsulate_prekey(
    record: bytes, signer_public_key: bytes, now: int
) -> XWingEncapsulation:
    """Verify a signed prekey before encapsulating to its X-Wing public key."""
    prekey = verify_prekey(record, signer_public_key, now)
    return encapsulate(XWING_SUITE, prekey.public_key)
