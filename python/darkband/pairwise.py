"""In-memory Darkband pairwise sessions and strict-room envelopes."""

import base64
import hmac
import json
from hashlib import sha256
from math import isfinite
from secrets import token_bytes
from threading import Lock
from typing import Literal, NamedTuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .identity import Chain, Trust, VerifiedInstance
from .mldsa import MLDSA_SIGNATURE_SIZE, generate_signing_keypair, sign, verify
from .prekey import verify_prekey
from .xwing import XWING_SUITE, decapsulate, encapsulate, generate_keypair

_CONTEXT = "asm/v1/envelope"
_MAX_INTEGER = 2**53 - 1
_MAX_AGE = 30 * 86400
_MAX_MESSAGES = 1000
_MAX_WIRE = 262144
_BLOCK = 1024
_MAX_RECIPIENTS = 3
_MAX_JSON_DEPTH = 64

JSONValue = str | int | float | bool | None | list["JSONValue"] | dict[str, "JSONValue"]


class Payload(NamedTuple):
    type: Literal["text/plain", "application/json"]
    body: JSONValue


class Peer(NamedTuple):
    agent_id: bytes
    instance_id: bytes
    chain: Chain


class Pair(NamedTuple):
    room: bytes
    epoch: int
    sender: Peer
    recipient: Peer
    prekey: bytes
    strict: bool


class _Opening(NamedTuple):
    opened_at: int
    prekey_id: bytes
    kem_ct: bytes


class _Session(NamedTuple):
    opening: _Opening
    session_id: bytes
    prekey_expiry: int


def _uint(value, field: str, limit: int = _MAX_INTEGER) -> int:
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError(f"Invalid {field}")
    return value


def _bytes(value, size: int, field: str) -> None:
    if type(value) is not bytes or len(value) != size:
        raise ValueError(f"Invalid {field}")


def _validate_pair(pair: Pair) -> None:
    if type(pair) is not Pair or type(pair.strict) is not bool or type(pair.prekey) is not bytes:
        raise ValueError("Invalid pair configuration")
    _bytes(pair.room, 32, "room ID")
    _uint(pair.epoch, "epoch")
    for peer in (pair.sender, pair.recipient):
        if type(peer) is not Peer or type(peer.chain) is not Chain:
            raise ValueError("Invalid pair peer")
        _bytes(peer.agent_id, 16, "agent ID")
        _bytes(peer.instance_id, 16, "instance ID")
        if type(peer.chain.admin) is not bytes or type(peer.chain.instance) is not bytes:
            raise ValueError("Invalid peer chain")
    if pair.sender.instance_id == pair.recipient.instance_id:
        raise ValueError("Pair requires two distinct instances")


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode(value, size: int | None = None) -> bytes:
    if type(value) is not str:
        raise ValueError("Binary fields must be base64url strings")
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if _b64(raw) != value or (size is not None and len(raw) != size):
        raise ValueError("Invalid base64url field or length")
    return raw


def _unique_fields(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return obj


def _json_fields(data: str | bytes, fields: set[str]) -> dict:
    try:
        obj = json.loads(
            data.decode("utf-8") if type(data) is bytes else data,
            object_pairs_hook=_unique_fields,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds the parser limit") from exc
    if type(obj) is not dict or obj.keys() != fields:
        raise ValueError("Invalid JSON fields")
    return obj


def _json(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _signature_input(header: bytes, ciphertext: bytes) -> bytes:
    return len(header).to_bytes(4, "big") + header + len(ciphertext).to_bytes(4, "big") + ciphertext


def _certificates(trust: Trust, pair: Pair, now: int) -> tuple[VerifiedInstance, VerifiedInstance]:
    sender, recipient = pair.sender, pair.recipient
    return (
        trust.verify(sender.chain, sender.agent_id, sender.instance_id, now),
        trust.verify(recipient.chain, recipient.agent_id, recipient.instance_id, now),
    )


def _prekey(pair: Pair, public_key: bytes, opened_at: int):
    prekey = verify_prekey(pair.prekey, public_key, opened_at)
    if pair.strict and prekey.kind != "one-time":
        raise ValueError("Strict rooms require a one-time prekey")
    return prekey


def _check_times(
    ts: int, exp: int, now: int, session: _Session,
    sender_cert: VerifiedInstance, recipient_cert: VerifiedInstance,
) -> None:
    opened_at = session.opening.opened_at
    if not opened_at <= ts < opened_at + _MAX_AGE:
        raise ValueError("Message falls outside the session lifetime")
    for cert in (sender_cert, recipient_cert):
        if not cert.valid_from <= opened_at <= ts < cert.expires_at:
            raise ValueError("Message or opening falls outside the certificate lifetime")
    if (
        ts > now + 300 or exp <= max(ts, now) or exp - ts > _MAX_AGE
        or exp > session.prekey_expiry + _MAX_AGE
    ):
        raise ValueError("Invalid message timestamp or expiry")


def _session_id(
    pair: Pair, opening: _Opening, sender_cert_hash: bytes, recipient_cert_hash: bytes,
) -> bytes:
    transcript = (
        bytes([XWING_SUITE]) + pair.sender.instance_id + pair.recipient.instance_id
        + sender_cert_hash + recipient_cert_hash + opening.prekey_id + opening.kem_ct
        + opening.opened_at.to_bytes(8, "big")
    )
    return sha256(transcript).digest()


def _chain_key(secret: bytes, session_id: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, session_id, b"asm/v1/root").derive(secret)


def _ratchet(chain_key: bytes) -> tuple[bytes, bytes]:
    return hmac.digest(chain_key, b"asm/v1/message", "sha256"), hmac.digest(
        chain_key, b"asm/v1/chain", "sha256"
    )


def _wrap_aad(session_id: bytes, index: int, message_id: bytes, pair: Pair) -> bytes:
    return (
        session_id + index.to_bytes(4, "big") + message_id + pair.room
        + pair.epoch.to_bytes(8, "big")
    )


def _commitment(content_key: bytes) -> bytes:
    return sha256(b"asm/v1/commit" + content_key).digest()


def _validate_json(value: JSONValue, budget: int = _MAX_WIRE, depth: int = 0) -> int:
    kind = type(value)
    # Count a lower bound on encoded size, including repeated references, before serializing.
    budget -= 1 + (len(value) if kind is str else 0)
    if budget < 0:
        raise ValueError("Envelope exceeds the wire limit")
    if kind is str:
        value.encode("utf-8")
    elif kind is int:
        if not -_MAX_INTEGER <= value <= _MAX_INTEGER:
            raise ValueError("JSON body integer exceeds the safe range")
    elif kind is float:
        if not isfinite(value) or (value.is_integer() and abs(value) > _MAX_INTEGER):
            raise ValueError("JSON body number is nonfinite or exceeds the safe integer range")
    elif kind is list or kind is dict:
        if depth >= _MAX_JSON_DEPTH:
            raise ValueError("JSON body exceeds the depth limit or contains a cycle")
        if kind is list:
            for child in value:
                budget = _validate_json(child, budget, depth + 1)
        else:
            for key, child in value.items():
                if type(key) is not str:
                    raise ValueError("JSON body keys must be strings")
                budget = _validate_json(key, budget, depth + 1)
                budget = _validate_json(child, budget, depth + 1)
    elif value is not None and kind is not bool:
        raise ValueError("Invalid JSON body value")
    return budget


def _validate_payload(payload: Payload) -> Payload:
    if type(payload.type) is not str:
        raise ValueError("Invalid payload type")
    if payload.type == "text/plain":
        if type(payload.body) is not str:
            raise ValueError("Invalid text payload")
        if len(payload.body) > _MAX_WIRE:
            raise ValueError("Envelope exceeds the wire limit")
        payload.body.encode("utf-8")
    elif payload.type == "application/json":
        _validate_json(payload.body)
    else:
        raise ValueError("Unsupported payload type")
    return payload


def _encode_body(body: str | Payload, recipient_count: int = 1) -> bytes:
    if type(body) is str:
        body = Payload("text/plain", body)
    if type(body) is not Payload:
        raise ValueError("Message body must be text or a typed payload")
    _validate_payload(body)
    payload = _json({"type": body.type, "body": body.body, "attachments": []}).encode("utf-8")
    if len(payload) > _MAX_WIRE:
        raise ValueError("Envelope exceeds the wire limit")
    length_prefixed = len(payload).to_bytes(4, "big") + payload
    padding = -len(length_prefixed) % _BLOCK
    if len(length_prefixed) + padding > (186 - 2 * (recipient_count - 1)) * _BLOCK:
        raise ValueError("Envelope exceeds the wire limit")
    return length_prefixed + bytes(padding)


def _decode_body(plaintext: bytes) -> Payload:
    end = 4 + int.from_bytes(plaintext[:4], "big")
    if not len(plaintext) - _BLOCK < end <= len(plaintext) or any(plaintext[end:]):
        raise ValueError("Invalid payload length or padding")
    payload = _json_fields(plaintext[4:end], {"type", "body", "attachments"})
    if payload["attachments"] != []:
        raise ValueError("Invalid payload attachments")
    return _validate_payload(Payload(payload["type"], payload["body"]))


def _start_sender(pair: Pair, sender: VerifiedInstance, recipient: VerifiedInstance, now: int):
    prekey = _prekey(pair, recipient.public_key, now)
    secret, kem_ct = encapsulate(XWING_SUITE, prekey.public_key)
    opening = _Opening(now, prekey.key_id, kem_ct)
    session_id = _session_id(pair, opening, sender.cert_hash, recipient.cert_hash)
    return _Session(opening, session_id, prekey.expires_at), _chain_key(secret, session_id)


def _wrap_recipient(
    pair: Pair, session: _Session, index: int, message_id: bytes, content_key: bytes,
    wrap_key: bytes, sender: VerifiedInstance, recipient: VerifiedInstance,
) -> dict:
    nonce = token_bytes(12)
    aad = _wrap_aad(session.session_id, index, message_id, pair)
    wrapped = nonce + AESGCM(wrap_key).encrypt(nonce, content_key, aad)
    return {
        "instance": _b64(pair.recipient.instance_id), "session_id": _b64(session.session_id),
        "n": index, "wrapped_key": _b64(wrapped), "prekey_id": _b64(session.opening.prekey_id),
        "kem_ct": _b64(session.opening.kem_ct), "opened_at": session.opening.opened_at,
        "sender_cert_hash": _b64(sender.cert_hash), "recipient_cert_hash": _b64(recipient.cert_hash),
    }


def _seal_envelope(
    pair: Pair, recipients: list[dict], signing_seed: bytes, message_id: bytes,
    content_key: bytes, plaintext: bytes, now: int, expires_at: int,
) -> str:
    nonce = token_bytes(12)
    header = _json({
        "suite": XWING_SUITE, "room": _b64(pair.room), "epoch": pair.epoch,
        "msg_id": _b64(message_id), "sender_agent": _b64(pair.sender.agent_id),
        "sender_instance": _b64(pair.sender.instance_id), "ts": now, "exp": expires_at,
        "recipients": recipients, "nonce": _b64(nonce), "key_commitment": _b64(_commitment(content_key)),
    }).encode("utf-8")
    ciphertext = AESGCM(content_key).encrypt(nonce, plaintext, header)
    signature = sign(_CONTEXT, _signature_input(header, ciphertext), signing_seed)
    wire = _json({"v": 1, "h": _b64(header), "c": _b64(ciphertext), "s": _b64(signature)})
    if len(wire.encode("utf-8")) > _MAX_WIRE:
        raise ValueError("Envelope exceeds the wire limit")
    return wire


def _read_recipient(header: dict, pair: Pair, ts: int) -> dict:
    recipients = header["recipients"]
    if not isinstance(recipients, list) or not 1 <= len(recipients) <= _MAX_RECIPIENTS:
        raise ValueError("Envelope requires one to three recipients")
    binary_fields = {
        "instance": 16, "session_id": 32, "wrapped_key": 60, "prekey_id": 32, "kem_ct": 1120,
        "sender_cert_hash": 32, "recipient_cert_hash": 32,
    }
    entries = []
    for fields in recipients:
        if type(fields) is not dict or fields.keys() != {*binary_fields, "n", "opened_at"}:
            raise ValueError("Invalid recipient fields")
        entries.append({
            **{name: _decode(fields[name], size) for name, size in binary_fields.items()},
            "n": _uint(fields["n"], "message index", _MAX_MESSAGES - 1),
            "opened_at": _uint(fields["opened_at"], "opening time"),
        })
    if len(entries) > 1:
        instances = {entry["instance"] for entry in entries}
        if len(instances) != len(entries) or pair.sender.instance_id in instances:
            raise ValueError("Room envelope requires distinct recipients")
        if len({entry["prekey_id"] for entry in entries}) != len(entries):
            raise ValueError("Room envelope requires distinct prekeys")
        if not pair.strict or pair.epoch != 1 or any(
            entry["n"] != 0 or entry["opened_at"] != ts or entry["sender_cert_hash"] != entries[0]["sender_cert_hash"]
            for entry in entries
        ):
            raise ValueError("Room envelope requires strict epoch 1, one-shot sessions and one sender certificate")
    for entry in entries:
        if entry["instance"] == pair.recipient.instance_id:
            return entry
    raise ValueError("Envelope is for a different recipient")


def seal_room(
    trust: Trust, pairs: list[Pair] | tuple[Pair, ...], signing_seed: bytes,
    body: str | Payload, now: int, expires_at: int, message_id: bytes,
) -> str:
    """Seal one payload with an independent one-time key wrap per strict room recipient."""
    _uint(now, "current time")
    _uint(expires_at, "expiry")
    _bytes(signing_seed, 32, "signing seed")
    _bytes(message_id, 16, "message ID")
    if not now < expires_at <= now + _MAX_AGE:
        raise ValueError("Invalid message timestamp or expiry")
    if not isinstance(pairs, (list, tuple)) or not 1 <= len(pairs) <= _MAX_RECIPIENTS:
        raise ValueError("Room envelope requires one to three recipients")
    pairs = tuple(pairs)
    first = pairs[0]
    for pair in pairs:
        _validate_pair(pair)
        if not pair.strict or pair.epoch != 1 or pair.room != first.room or pair.sender != first.sender:
            raise ValueError("Room envelope requires the same sender and strict epoch 1 room")
    if len({pair.recipient.instance_id for pair in pairs}) != len(pairs):
        raise ValueError("Room envelope requires distinct recipients")

    sequence = trust.sequence
    sender = trust.verify(first.sender.chain, first.sender.agent_id, first.sender.instance_id, now)
    if generate_signing_keypair(signing_seed).public_key != sender.public_key:
        raise ValueError("Signing seed does not match the sender certificate")
    plaintext = _encode_body(body, len(pairs))
    content_key = token_bytes(32)
    recipients = []
    for pair in pairs:
        peer = pair.recipient
        recipient = trust.verify(peer.chain, peer.agent_id, peer.instance_id, now)
        if any(cert.kind != "agent" or cert.co_hosted for cert in (sender, recipient)):
            raise ValueError("Room membership does not match the strict room policy")
        session, chain = _start_sender(pair, sender, recipient, now)
        _check_times(now, expires_at, now, session, sender, recipient)
        wrap_key, _ = _ratchet(chain)
        recipients.append(_wrap_recipient(pair, session, 0, message_id, content_key, wrap_key, sender, recipient))
    if len({entry["prekey_id"] for entry in recipients}) != len(recipients):
        raise ValueError("Room envelope requires distinct prekeys")
    wire = _seal_envelope(first, recipients, signing_seed, message_id, content_key, plaintext, now, expires_at)
    if trust.sequence != sequence:
        raise ValueError("Revocation list changed during sealing")
    return wire


class Sender:
    """Seal payloads to the verified recipient in a single pairwise session."""

    def __init__(self, trust: Trust, pair: Pair, signing_seed: bytes):
        _validate_pair(pair)
        _bytes(signing_seed, 32, "signing seed")
        self._trust, self._pair = trust, pair
        self._signing_seed = signing_seed
        self._signing_public_key = generate_signing_keypair(signing_seed).public_key
        self._lock = Lock()
        self._session: _Session | None = None
        self._chain_key: bytes | None = None
        self._index = 0

    def seal(self, body: str | Payload, now: int, expires_at: int) -> str:
        """Seal a payload and advance the sending ratchet on success."""
        with self._lock:
            return self._seal(body, now, expires_at)

    def _seal(self, body: str | Payload, now: int, expires_at: int) -> str:
        _uint(now, "current time")
        _uint(expires_at, "expiry")
        _uint(self._index, "message index", _MAX_MESSAGES - 1)
        pair = self._pair
        trust_sequence = self._trust.sequence
        sender_cert, recipient_cert = _certificates(self._trust, pair, now)
        if self._signing_public_key != sender_cert.public_key:
            raise ValueError("Signing seed does not match the sender certificate")
        plaintext = _encode_body(body)

        session, chain_key = self._session, self._chain_key
        if session is None:
            session, chain_key = _start_sender(pair, sender_cert, recipient_cert, now)
        _check_times(now, expires_at, now, session, sender_cert, recipient_cert)

        wrap_key, next_chain = _ratchet(chain_key)
        content_key, message_id = token_bytes(32), token_bytes(16)
        recipient = _wrap_recipient(
            pair, session, self._index, message_id, content_key, wrap_key, sender_cert, recipient_cert,
        )
        wire = _seal_envelope(
            pair, [recipient], self._signing_seed, message_id, content_key, plaintext, now, expires_at,
        )
        if self._trust.sequence != trust_sequence:
            raise ValueError("Revocation list changed during sealing")

        self._index += 1
        self._chain_key = next_chain if self._index < _MAX_MESSAGES else None
        self._session = session
        return wire


class Receiver:
    """Verify and open payloads from the pinned sender in a single pairwise session."""

    def __init__(self, trust: Trust, pair: Pair, prekey_seed: bytes):
        _validate_pair(pair)
        _bytes(prekey_seed, 32, "prekey seed")
        self._trust, self._pair = trust, pair
        self._prekey_seed: bytes | None = prekey_seed
        self._prekey_public = generate_keypair(XWING_SUITE, seed=prekey_seed).public_key
        self._lock = Lock()
        self._session: _Session | None = None
        self._chain_key: bytes | None = None
        self._index = 0
        self._skipped: dict[int, bytes] = {}
        self._seen_ids: set[bytes] = set()

    def open(self, wire: str, now: int) -> str:
        """Open a text payload, consuming the keys for any authenticated payload."""
        payload = self.open_payload(wire, now)
        if payload.type != "text/plain":
            raise ValueError("Payload type must be text/plain; use open_payload for JSON")
        return payload.body

    def open_payload(self, wire: str, now: int) -> Payload:
        """Open an authenticated envelope, consuming its keys even if its payload is invalid."""
        with self._lock:
            return self._open(wire, now)

    def _open(self, wire: str, now: int) -> Payload:
        _uint(now, "current time")
        if type(wire) is not str or len(wire) > _MAX_WIRE or len(wire.encode("utf-8")) > _MAX_WIRE:
            raise ValueError("Invalid envelope or wire size")
        outer = _json_fields(wire, {"v", "h", "c", "s"})
        if _uint(outer["v"], "version") != 1:
            raise ValueError("Unsupported envelope version")
        header_bytes = _decode(outer["h"])
        ciphertext = _decode(outer["c"])
        signature = _decode(outer["s"], MLDSA_SIGNATURE_SIZE)
        if len(ciphertext) < _BLOCK + 16 or (len(ciphertext) - 16) % _BLOCK:
            raise ValueError("Invalid ciphertext length")
        header = _json_fields(header_bytes, {
            "suite", "room", "epoch", "msg_id", "sender_agent", "sender_instance",
            "ts", "exp", "recipients", "nonce", "key_commitment",
        })
        pair = self._pair
        if (
            _uint(header["suite"], "suite") != XWING_SUITE
            or _decode(header["room"], 32) != pair.room
            or _uint(header["epoch"], "epoch") != pair.epoch
            or _decode(header["sender_agent"], 16) != pair.sender.agent_id
            or _decode(header["sender_instance"], 16) != pair.sender.instance_id
        ):
            raise ValueError("Envelope is for a different pair, room, epoch, or suite")
        ts, exp = _uint(header["ts"], "send time"), _uint(header["exp"], "expiry")
        entry = _read_recipient(header, pair, ts)
        index = entry["n"]
        msg_id = _decode(header["msg_id"], 16)
        nonce = _decode(header["nonce"], 12)
        commitment = _decode(header["key_commitment"], 32)
        wrapped = entry["wrapped_key"]
        opening = _Opening(entry["opened_at"], entry["prekey_id"], entry["kem_ct"])
        sid = entry["session_id"]
        trust_sequence = self._trust.sequence
        sender_cert, recipient_cert = _certificates(self._trust, pair, now)
        if (
            entry["sender_cert_hash"] != sender_cert.cert_hash
            or entry["recipient_cert_hash"] != recipient_cert.cert_hash
            or _session_id(pair, opening, sender_cert.cert_hash, recipient_cert.cert_hash) != sid
        ):
            raise ValueError("Session transcript or certificate mismatch")
        if not verify(
            _CONTEXT, _signature_input(header_bytes, ciphertext), signature, sender_cert.public_key
        ):
            raise ValueError("Invalid envelope signature")
        if msg_id in self._seen_ids or (index < self._index and index not in self._skipped):
            raise ValueError("Replayed envelope")

        session, chain_key = self._session, self._chain_key
        if session is None:
            prekey = _prekey(pair, recipient_cert.public_key, opening.opened_at)
            if prekey.key_id != opening.prekey_id or prekey.public_key != self._prekey_public:
                raise ValueError("Prekey ID or private seed mismatch")
            session = _Session(opening, sid, prekey.expires_at)
        elif session.opening != opening or session.session_id != sid:
            raise ValueError("Session setup changed")
        _check_times(ts, exp, now, session, sender_cert, recipient_cert)
        if self._session is None:
            chain_key = _chain_key(decapsulate(XWING_SUITE, opening.kem_ct, self._prekey_seed), sid)

        skipped = {}
        if index < self._index:
            wrap_key = self._skipped[index]
        else:
            for counter in range(self._index, index):
                skipped[counter], chain_key = _ratchet(chain_key)
            wrap_key, chain_key = _ratchet(chain_key)
        try:
            aad = _wrap_aad(sid, index, msg_id, pair)
            content_key = AESGCM(wrap_key).decrypt(wrapped[:12], wrapped[12:], aad)
            if not hmac.compare_digest(_commitment(content_key), commitment):
                raise ValueError("Invalid content key commitment")
            plaintext = AESGCM(content_key).decrypt(nonce, ciphertext, header_bytes)
        except InvalidTag as exc:
            raise ValueError("Envelope authentication failed") from exc
        if self._trust.sequence != trust_sequence:
            raise ValueError("Revocation list changed during opening")
        payload: Payload | ValueError
        try:
            payload = _decode_body(plaintext)
        except ValueError as exc:
            payload = exc
        if self._trust.sequence != trust_sequence:
            raise ValueError("Revocation list changed during opening")

        if index < self._index:
            del self._skipped[index]
        else:
            self._skipped.update(skipped)
            self._index = index + 1
            self._chain_key = chain_key if self._index < _MAX_MESSAGES else None
        self._seen_ids.add(msg_id)
        self._session = session
        self._prekey_seed = None
        if isinstance(payload, ValueError):
            raise payload
        return payload
