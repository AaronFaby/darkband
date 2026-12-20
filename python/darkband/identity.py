"""Darkband certificate chains and cumulative revocation snapshots."""

from collections.abc import Sequence
from hashlib import sha256
from struct import Struct
from threading import Lock
from typing import NamedTuple

from .mldsa import MLDSA_SIGNATURE_SIZE, generate_signing_keypair, sign, verify

_VERSION = 1
_EVENT_LIST = 2
_PERSISTENT_CERT = 2
_PERSISTENT_LIST = 3
NO_EXPIRY = 253402300799  # 9999-12-31T23:59:59Z
_ADMIN = 1
_INSTANCE = 2
_REVOCATION_SIGNER = 3
_DAY = 86400
_CLOCK_SKEW = 300
_MAX_HISTORICAL_AGE = 60 * _DAY
_MAX_U53 = 2**53 - 1
_ID_SIZE = 16
_KEY_SIZE = 1952
_ZERO_ID = bytes(_ID_SIZE)
_CERT_CONTEXT = "asm/v1/cert"
_LIST_CONTEXT = "asm/v1/revocation"
_CERT_BODY = Struct(f">BB32s16s16sQQ16s16sBB{_KEY_SIZE}s")
_CERT_SIZE = _CERT_BODY.size + MLDSA_SIGNATURE_SIZE
_LIST_HEADER = Struct(">B32s16sQQQII")
_SERIAL_ENTRY = Struct(">16sQ")


class Chain(NamedTuple):
    admin: bytes
    instance: bytes


class VerifiedInstance(NamedTuple):
    public_key: bytes
    cert_hash: bytes
    kind: str
    co_hosted: bool
    valid_from: int
    expires_at: int


class _Certificate(NamedTuple):
    org: bytes
    issuer: bytes
    serial: bytes
    valid_from: int
    expires_at: int
    agent_id: bytes
    instance_id: bytes
    kind: int
    co_hosted: int
    public_key: bytes


class _Revocations(NamedTuple):
    sequence: int
    issued_at: int
    next_update: int
    signer_valid_from: int
    instances: set[bytes]
    serials: dict[bytes, int]
    digest: bytes


def _require_bytes(value: bytes, name: str, size: int | None = None) -> None:
    if type(value) is not bytes or (size is not None and len(value) != size):
        raise ValueError(f"Invalid {name} length or type")


def _require_u53(value: int) -> None:
    if type(value) is not int or not 0 <= value <= _MAX_U53:
        raise ValueError("Expected a nonnegative safe integer")


def _require_interval(start: int, end: int, maximum: int) -> None:
    _require_u53(start)
    _require_u53(end)
    if not 0 < end - start <= maximum:
        raise ValueError("Invalid validity interval")


def _require_lifetime(cert: _Certificate, role: int) -> None:
    maximum = {_INSTANCE: 30 * _DAY, _REVOCATION_SIGNER: 90 * _DAY}.get(role, _MAX_U53)
    _require_interval(cert.valid_from, cert.expires_at, NO_EXPIRY if cert.expires_at == NO_EXPIRY else maximum)


def _read_certificate(record: bytes, role: int) -> _Certificate:
    _require_bytes(record, "certificate", _CERT_SIZE)
    version, actual_role, *fields = _CERT_BODY.unpack_from(record)
    cert = _Certificate(*fields)
    if version != (_PERSISTENT_CERT if cert.expires_at == NO_EXPIRY else _VERSION) or actual_role != role:
        raise ValueError("Invalid certificate version or role")
    if role == _INSTANCE:
        if cert.kind not in (1, 2) or cert.co_hosted not in (0, 1):
            raise ValueError("Invalid instance kind or hosting")
    elif cert.agent_id != _ZERO_ID or cert.instance_id != _ZERO_ID or cert.kind or cert.co_hosted:
        raise ValueError("Unexpected identity fields on a non-instance certificate")
    if role == _ADMIN and cert.issuer != _ZERO_ID:
        raise ValueError("Invalid admin issuer")
    _require_lifetime(cert, role)
    return cert


def _certificate_body(role: int, cert: _Certificate) -> bytes:
    _require_bytes(cert.public_key, "certificate public key", _KEY_SIZE)
    _require_bytes(cert.serial, "certificate serial", _ID_SIZE)
    _require_bytes(cert.agent_id, "agent ID", _ID_SIZE)
    _require_bytes(cert.instance_id, "instance ID", _ID_SIZE)
    _require_lifetime(cert, role)
    return _CERT_BODY.pack(_PERSISTENT_CERT if cert.expires_at == NO_EXPIRY else _VERSION, role, *cert)


def _require_child(child: _Certificate, admin: _Certificate) -> None:
    if (child.expires_at == NO_EXPIRY) != (admin.expires_at == NO_EXPIRY):
        raise ValueError("Certificate identity policy mismatch")
    if child.serial == admin.serial or child.valid_from < admin.valid_from or child.expires_at > admin.expires_at:
        raise ValueError("Invalid child certificate serial or lifetime")


def _sign_as(body: bytes, context: str, seed: bytes, issuer_public_key: bytes) -> bytes:
    signature = sign(context, body, seed)
    if not verify(context, body, signature, issuer_public_key):
        raise ValueError("Signing seed does not match issuer")
    return body + signature


def sign_admin(
    master_seed: bytes, *, public_key: bytes, serial: bytes, valid_from: int, expires_at: int
) -> bytes:
    _require_bytes(master_seed, "master seed", 32)
    org = sha256(generate_signing_keypair(master_seed).public_key).digest()
    cert = _Certificate(org, _ZERO_ID, serial, valid_from, expires_at, _ZERO_ID, _ZERO_ID, 0, 0, public_key)
    body = _certificate_body(_ADMIN, cert)
    return body + sign(_CERT_CONTEXT, body, master_seed)


def sign_instance(
    admin_cert: bytes, admin_seed: bytes, *, public_key: bytes, serial: bytes, valid_from: int, expires_at: int,
    agent_id: bytes, instance_id: bytes, kind: str, co_hosted: bool,
) -> bytes:
    admin = _read_certificate(admin_cert, _ADMIN)
    if type(kind) is not str or kind not in ("agent", "human") or type(co_hosted) is not bool:
        raise ValueError("Invalid instance kind or hosting")
    cert = _Certificate(
        admin.org, admin.serial, serial, valid_from, expires_at,
        agent_id, instance_id, 1 if kind == "agent" else 2, int(co_hosted), public_key,
    )
    body = _certificate_body(_INSTANCE, cert)
    _require_child(cert, admin)
    return _sign_as(body, _CERT_CONTEXT, admin_seed, admin.public_key)


def sign_revocation_signer(
    admin_cert: bytes, admin_seed: bytes, *, public_key: bytes, serial: bytes, valid_from: int, expires_at: int
) -> bytes:
    admin = _read_certificate(admin_cert, _ADMIN)
    cert = _Certificate(admin.org, admin.serial, serial, valid_from, expires_at, _ZERO_ID, _ZERO_ID, 0, 0, public_key)
    body = _certificate_body(_REVOCATION_SIGNER, cert)
    _require_child(cert, admin)
    return _sign_as(body, _CERT_CONTEXT, admin_seed, admin.public_key)


def _require_list_interval(issued_at: int, next_update: int, signer: _Certificate, event_driven: bool) -> None:
    persistent = signer.expires_at == NO_EXPIRY
    if persistent and not event_driven:
        raise ValueError("Persistent identities require event-driven revocation")
    _require_interval(issued_at, next_update, NO_EXPIRY if persistent else 90 * _DAY if event_driven else _DAY)
    if event_driven and next_update != signer.expires_at:
        raise ValueError("Event-driven list must end at signer expiry")
    if issued_at < signer.valid_from or next_update > signer.expires_at:
        raise ValueError("Revocation list outlives signer interval")


def sign_revocations(
    signer_cert: bytes, signer_seed: bytes, *, sequence: int, issued_at: int, next_update: int,
    denied_instance_ids: Sequence[bytes], revoked_serials: Sequence[tuple[bytes, int]], event_driven: bool = False,
) -> bytes:
    signer = _read_certificate(signer_cert, _REVOCATION_SIGNER)
    _require_u53(sequence)
    _require_list_interval(issued_at, next_update, signer, event_driven)
    instances = tuple(denied_instance_ids)
    entries = tuple(revoked_serials)
    for instance_id in instances:
        _require_bytes(instance_id, "denied instance ID", _ID_SIZE)
    for serial, expires_at in entries:
        _require_bytes(serial, "revoked serial", _ID_SIZE)
        _require_u53(expires_at)
    if len(set(instances)) != len(instances) or len(dict(entries)) != len(entries):
        raise ValueError("Duplicate revocation entry")
    header = _LIST_HEADER.pack(
        _PERSISTENT_LIST if signer.expires_at == NO_EXPIRY else _EVENT_LIST if event_driven else _VERSION,
        signer.org, signer.serial, sequence, issued_at, next_update, len(instances), len(entries),
    )
    body = header + b"".join(sorted(instances)) + b"".join(_SERIAL_ENTRY.pack(*entry) for entry in sorted(entries))
    return _sign_as(body, _LIST_CONTEXT, signer_seed, signer.public_key)


def _require_signature(record: bytes, context: str, public_key: bytes) -> None:
    if not verify(context, record[:-MLDSA_SIGNATURE_SIZE], record[-MLDSA_SIGNATURE_SIZE:], public_key):
        raise ValueError("Invalid identity signature")


def _require_fresh_list(issued_at: int, next_update: int, now: int) -> None:
    if issued_at - now > _CLOCK_SKEW or now >= next_update - _CLOCK_SKEW:
        raise ValueError("Revocation list is not current")


def _read_revocations(record: bytes, admin: _Certificate, signer: _Certificate, now: int, event_driven: bool) -> _Revocations:
    _require_bytes(record, "revocation list")
    if len(record) < _LIST_HEADER.size + MLDSA_SIGNATURE_SIZE:
        raise ValueError("Invalid revocation list length")
    version, org, signer_serial, sequence, issued_at, next_update, instance_count, serial_count = _LIST_HEADER.unpack_from(record)
    expected = _PERSISTENT_LIST if signer.expires_at == NO_EXPIRY else _EVENT_LIST if event_driven else _VERSION
    if version != expected or org != signer.org or signer_serial != signer.serial:
        raise ValueError("Invalid revocation list version or signer")
    serial_offset = _LIST_HEADER.size + instance_count * _ID_SIZE
    if len(record) != serial_offset + serial_count * _SERIAL_ENTRY.size + MLDSA_SIGNATURE_SIZE:
        raise ValueError("Invalid revocation list length")
    _require_u53(sequence)
    _require_list_interval(issued_at, next_update, signer, event_driven)
    _require_fresh_list(issued_at, next_update, now)
    _require_signature(record, _LIST_CONTEXT, signer.public_key)

    instances = set()
    previous = b""
    for offset in range(_LIST_HEADER.size, serial_offset, _ID_SIZE):
        instance_id = record[offset:offset + _ID_SIZE]
        if instance_id <= previous:
            raise ValueError("Unsorted or repeated denied instance")
        instances.add(instance_id)
        previous = instance_id
    serials = {}
    previous = b""
    for offset in range(serial_offset, len(record) - MLDSA_SIGNATURE_SIZE, _SERIAL_ENTRY.size):
        serial, expires_at = _SERIAL_ENTRY.unpack_from(record, offset)
        if serial <= previous:
            raise ValueError("Unsorted or repeated revoked serial")
        _require_u53(expires_at)
        serials[serial] = expires_at
        previous = serial
    if admin.serial in serials or signer.serial in serials:
        raise ValueError("Revoked list signer chain")
    return _Revocations(sequence, issued_at, next_update, signer.valid_from, instances, serials, sha256(record).digest())


def _require_current_certificate(cert: _Certificate, now: int) -> None:
    if not cert.valid_from <= now < cert.expires_at:
        raise ValueError("Certificate is outside its validity interval")


class Trust:
    """Verify identities with the pinned organization key and current revocations."""

    def __init__(self, master_public_key: bytes, *, event_driven: bool = False, persistent: bool = False):
        self._persistent = persistent
        self._event_driven = event_driven or persistent
        _require_bytes(master_public_key, "pinned master public key", _KEY_SIZE)
        self._master = master_public_key
        self._org = sha256(master_public_key).digest()
        # shortcut: revision history lives in memory until the client has durable local trust storage.
        self._current: _Revocations | None = None
        self._lock = Lock()

    @property
    def sequence(self) -> int | None:
        with self._lock:
            return self._current.sequence if self._current else None

    def _verify_chain(self, admin_record: bytes, child_record: bytes, role: int, now: int) -> tuple[_Certificate, _Certificate]:
        _require_u53(now)
        admin = _read_certificate(admin_record, _ADMIN)
        if (admin.expires_at == NO_EXPIRY) != self._persistent:
            raise ValueError("Administrator identity policy mismatch")
        child = _read_certificate(child_record, role)
        _require_child(child, admin)
        _require_current_certificate(admin, now)
        _require_current_certificate(child, now)
        if admin.org != self._org or child.org != admin.org or child.issuer != admin.serial:
            raise ValueError("Certificate chain does not match its organization or issuer")
        _require_signature(admin_record, _CERT_CONTEXT, self._master)
        _require_signature(child_record, _CERT_CONTEXT, admin.public_key)
        return admin, child

    def update(self, admin_cert: bytes, signer_cert: bytes, revocations: bytes, now: int) -> None:
        admin, signer = self._verify_chain(admin_cert, signer_cert, _REVOCATION_SIGNER, now)
        candidate = _read_revocations(revocations, admin, signer, now, self._event_driven)
        with self._lock:
            current = self._current
            if current:
                if candidate.sequence < current.sequence or (
                    candidate.sequence == current.sequence and candidate.digest != current.digest
                ):
                    raise ValueError("Revocation sequence rollback or conflict")
                if admin.serial in current.serials or signer.serial in current.serials:
                    raise ValueError("Previously revoked list signer chain")
                if not current.instances <= candidate.instances:
                    raise ValueError("Revocation list dropped a denied instance")
                for serial, expires_at in current.serials.items():
                    if serial in candidate.serials:
                        if candidate.serials[serial] != expires_at:
                            raise ValueError("Revocation list changed a revoked serial expiry")
                    elif now - _MAX_HISTORICAL_AGE - _CLOCK_SKEW < expires_at:
                        raise ValueError("Revocation list dropped a revoked serial")
            self._current = candidate

    def verify(self, chain: Chain, expected_agent_id: bytes, expected_instance_id: bytes, now: int) -> VerifiedInstance:
        return self.verify_historical(chain, expected_agent_id, expected_instance_id, now, now)

    def verify_historical(
        self, chain: Chain, expected_agent_id: bytes, expected_instance_id: bytes, now: int, signed_at: int,
    ) -> VerifiedInstance:
        _require_u53(now)
        _require_bytes(expected_agent_id, "expected agent ID", _ID_SIZE)
        _require_bytes(expected_instance_id, "expected instance ID", _ID_SIZE)
        admin_record, instance_record = chain
        admin, child = self._verify_chain(admin_record, instance_record, _INSTANCE, signed_at)
        if child.agent_id != expected_agent_id or child.instance_id != expected_instance_id:
            raise ValueError("Certificate does not match expected identity")
        cert_hash = sha256(instance_record).digest()
        with self._lock:
            current = self._current
            if current is None or now < current.signer_valid_from:
                raise ValueError("No current revocation list")
            _require_fresh_list(current.issued_at, current.next_update, now)
            if expected_instance_id in current.instances or admin.serial in current.serials or child.serial in current.serials:
                raise ValueError("Revoked instance or certificate")
        if now - signed_at > _MAX_HISTORICAL_AGE:
            raise ValueError("Certificate time is outside the historical verification window")
        kind = "agent" if child.kind == 1 else "human"
        return VerifiedInstance(child.public_key, cert_hash, kind, bool(child.co_hosted), child.valid_from, child.expires_at)
