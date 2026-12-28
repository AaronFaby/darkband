"""Darkband pairwise sessions and room envelopes."""

import base64
import hmac
import json
import re
from hashlib import sha256
from math import isfinite
from secrets import token_bytes
from threading import Lock
from typing import Literal, NamedTuple, TypedDict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .identity import Chain, Trust, VerifiedInstance
from .mldsa import MLDSA_SIGNATURE_SIZE, generate_signing_keypair, sign, verify
from .prekey import PrekeyValidityError, verify_prekey
from .xwing import XWING_SUITE, decapsulate, encapsulate, generate_keypair

_CONTEXT = "asm/v1/envelope"
_ACK_CONTEXT = "asm/v1/session-ack"
_CONTROL_FIELDS = ("room", "sender", "recipient", "session_id", "iat", "exp")
_CONTROL_MAX_LIFETIME = 86400
_MAX_INTEGER = 2**53 - 1
_MAX_AGE = 30 * 86400
_CLOCK_SKEW = 300
_MAX_MESSAGES = 1000
_MAX_WIRE = 524288
_BLOCK = 1024
_MAX_RECIPIENTS = 127
_MAX_JSON_DEPTH = 64
_INVALID_ATTACHMENT_NAME = re.compile(r"[/\\\x00-\x1f\x7f\ud800-\udfff]")

JSONValue = str | int | float | bool | None | list["JSONValue"] | dict[str, "JSONValue"]


class Attachment(TypedDict):
    name: str
    data: str


class Payload(NamedTuple):
    type: Literal["text/plain", "application/json"]
    body: JSONValue
    attachments: list[Attachment] | None = None


class EnvelopeError(ValueError):
    """A permanent rejection of an incoming envelope."""


class FutureEnvelopeError(ValueError):
    """An authenticated envelope arrived ahead of the local clock."""


class PayloadError(EnvelopeError):
    """The receiver already consumed this authenticated envelope's keys."""


class Peer(NamedTuple):
    agent_id: bytes
    instance_id: bytes
    chain: Chain
    historical_chains: tuple[Chain, ...] = ()
    message_chain: Chain | None = None


class Pair(NamedTuple):
    room: bytes
    epoch: int
    sender: Peer
    recipient: Peer
    prekey: bytes
    strict: bool
    allow_co_hosted: bool = False
    allow_humans: bool = False


class SessionTarget(NamedTuple):
    pair: Pair
    state: dict | None = None
    acknowledged: bool = False


class _Opening(NamedTuple):
    opened_at: int
    prekey_id: bytes
    kem_ct: bytes


class _Session(NamedTuple):
    opening: _Opening
    session_id: bytes
    prekey_expiry: int
    sender_cert_hash: bytes
    recipient_cert_hash: bytes
    sender_key_hash: bytes
    recipient_key_hash: bytes


def _uint(value, field: str, limit: int = _MAX_INTEGER) -> int:
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError(f"Invalid {field}")
    return value


def _bytes(value, size: int, field: str) -> None:
    if type(value) is not bytes or len(value) != size:
        raise ValueError(f"Invalid {field}")


def _validate_pair(pair: Pair) -> None:
    if (
        type(pair) is not Pair or type(pair.strict) is not bool or type(pair.allow_co_hosted) is not bool
        or type(pair.allow_humans) is not bool or type(pair.prekey) is not bytes
    ):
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


def _require_pair_policy(pair: Pair, *peers: VerifiedInstance) -> None:
    if not pair.allow_humans and any(peer.kind != "agent" for peer in peers):
        raise EnvelopeError("Room membership requires agents")
    if not pair.allow_co_hosted and any(peer.co_hosted for peer in peers):
        raise EnvelopeError("Room membership requires independently hosted agents")


def _certificates(trust: Trust, pair: Pair, now: int) -> tuple[VerifiedInstance, VerifiedInstance]:
    sender, recipient = pair.sender, pair.recipient
    credentials = (
        trust.verify(sender.chain, sender.agent_id, sender.instance_id, now),
        trust.verify(recipient.chain, recipient.agent_id, recipient.instance_id, now),
    )
    _require_pair_policy(pair, *credentials)
    return credentials


def _same_peer(current: VerifiedInstance, other: VerifiedInstance) -> bool:
    return (current.public_key, current.kind, current.co_hosted) == (other.public_key, other.kind, other.co_hosted)


def _opening_certificate(trust: Trust, peer: Peer, current: VerifiedInstance, cert_hash: bytes, at: int, now: int):
    if current.cert_hash == cert_hash and current.valid_from <= at < current.expires_at:
        return current
    for chain in peer.historical_chains:
        if sha256(chain.instance).digest() == cert_hash:
            original = trust.verify_historical(chain, peer.agent_id, peer.instance_id, now, at)
            if _same_peer(current, original):
                return original
    raise EnvelopeError("Session transcript or certificate mismatch")


def _prekey(pair: Pair, public_key: bytes, opened_at: int):
    prekey = verify_prekey(pair.prekey, public_key, opened_at)
    if pair.strict and prekey.kind != "one-time":
        raise ValueError("Strict rooms require a one-time prekey")
    return prekey


def _outside_validity_window(ts: int, exp: int, now: int, opened_at: int) -> bool:
    return not opened_at <= ts < opened_at + _MAX_AGE or exp <= max(ts, now) or exp - ts > _MAX_AGE


def _check_times(now: int, exp: int, session: _Session, repeat_setup: bool) -> None:
    if _outside_validity_window(now, exp, now, session.opening.opened_at) or (
        repeat_setup and exp > session.prekey_expiry + _MAX_AGE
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


def _new_session(pair: Pair, opening: _Opening, expiry: int, sender: VerifiedInstance, recipient: VerifiedInstance):
    return _Session(
        opening, _session_id(pair, opening, sender.cert_hash, recipient.cert_hash), expiry,
        sender.cert_hash, recipient.cert_hash, sha256(sender.public_key).digest(), sha256(recipient.public_key).digest(),
    )


def _binding(pair: Pair) -> dict:
    return {
        "room": _b64(pair.room), "epoch": pair.epoch, "strict": pair.strict, "record": _b64(pair.prekey),
        "senderAgent": _b64(pair.sender.agent_id), "senderInstance": _b64(pair.sender.instance_id),
        "recipientAgent": _b64(pair.recipient.agent_id), "recipientInstance": _b64(pair.recipient.instance_id),
    }


def _snapshot(pair: Pair, session: _Session, index: int, chain: bytes | None) -> dict:
    opening = session.opening
    return {
        **_binding(pair), "sessionId": _b64(session.session_id), "next": index,
        "chainKey": None if chain is None else _b64(chain), "openedAt": opening.opened_at,
        "prekeyExpiry": session.prekey_expiry, "prekeyId": _b64(opening.prekey_id), "kemCiphertext": _b64(opening.kem_ct),
        "senderCertHash": _b64(session.sender_cert_hash), "recipientCertHash": _b64(session.recipient_cert_hash),
        "senderKeyHash": _b64(session.sender_key_hash), "recipientKeyHash": _b64(session.recipient_key_hash),
    }


def _restore(pair: Pair, state: dict) -> tuple[_Session, int, bytes | None]:
    if type(state) is not dict or any(
        type(state.get(key)) is not type(value) or state[key] != value for key, value in _binding(pair).items()
    ):
        raise ValueError("Saved session does not match the pair")
    index = _uint(state.get("next"), "saved message index", _MAX_MESSAGES)
    opened = _uint(state.get("openedAt"), "saved opening time")
    expiry = _uint(state.get("prekeyExpiry"), "saved prekey expiry")
    sid = _decode(state.get("sessionId"), 32)
    chain = state.get("chainKey", "")
    if index < 1 or expiry <= opened or (index == _MAX_MESSAGES) != (chain is None):
        raise ValueError("Invalid saved session bounds")
    opening = _Opening(opened, _decode(state.get("prekeyId"), 32), _decode(state.get("kemCiphertext"), 1120))
    sender_hash, recipient_hash = _decode(state.get("senderCertHash"), 32), _decode(state.get("recipientCertHash"), 32)
    sender_pin, recipient_pin = _decode(state.get("senderKeyHash"), 32), _decode(state.get("recipientKeyHash"), 32)
    if _session_id(pair, opening, sender_hash, recipient_hash) != sid:
        raise ValueError("Invalid saved session transcript")
    return _Session(opening, sid, expiry, sender_hash, recipient_hash, sender_pin, recipient_pin), index, (
        None if chain is None else _decode(chain, 32)
    )


def _check_pins(session: _Session, sender: VerifiedInstance, recipient: VerifiedInstance):
    if (
        session.sender_key_hash != sha256(sender.public_key).digest()
        or session.recipient_key_hash != sha256(recipient.public_key).digest()
    ):
        raise ValueError("Saved session does not match the current peer keys")


def _validate_restored(pair: Pair, session: _Session, sender: VerifiedInstance, recipient: VerifiedInstance):
    _check_pins(session, sender, recipient)
    prekey = _prekey(pair, recipient.public_key, session.opening.opened_at)
    if prekey.key_id != session.opening.prekey_id or prekey.expires_at != session.prekey_expiry:
        raise ValueError("Invalid saved session prekey")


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
        if not isfinite(value) or abs(value) > _MAX_INTEGER:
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


def _validate_attachments(attachments: list[Attachment], budget: int | None) -> list[Attachment]:
    if type(attachments) is not list:
        raise ValueError("Invalid payload attachments")
    if budget is not None:
        # Bound the cost of serializing SDK inputs. Received payloads are already wire-bounded.
        budget -= 1 + len(attachments) * len('{"name":"","data":""},')
        if budget < 0:
            raise ValueError("Envelope exceeds the wire limit")
    names = set()
    files: list[Attachment] = []
    for attachment in attachments:
        if (
            type(attachment) is not dict or len(attachment) != 2
            or any(type(field) is not str for field in attachment) or attachment.keys() != {"name", "data"}
        ):
            raise ValueError("Invalid payload attachments")
        name, data = attachment["name"], attachment["data"]
        if type(name) is not str or type(data) is not str:
            raise ValueError("Invalid payload attachments")
        if budget is not None:
            budget -= len(name) + len(data)
            if budget < 0:
                raise ValueError("Envelope exceeds the wire limit")
        if name in ("", ".", "..") or _INVALID_ATTACHMENT_NAME.search(name) or name in names:
            raise ValueError("Invalid payload attachments")
        try:
            _decode(data)
        except ValueError:
            raise ValueError("Invalid payload attachments") from None
        names.add(name)
        files.append({"name": name, "data": data})
    return files


def _validate_payload(payload: Payload, budget: int | None = None) -> Payload:
    if type(payload.type) is not str:
        raise ValueError("Invalid payload type")
    if payload.type == "text/plain":
        if type(payload.body) is not str:
            raise ValueError("Invalid text payload")
    elif payload.type != "application/json":
        raise ValueError("Unsupported payload type")
    remaining = _validate_json(payload.body, _MAX_WIRE if budget is None else budget)
    if payload.attachments is not None:
        attachments = _validate_attachments(payload.attachments, None if budget is None else remaining)
        return payload._replace(attachments=attachments)
    return payload


def _encode_body(body: str | Payload, recipient_count: int = 1) -> bytes:
    if type(body) is str:
        body = Payload("text/plain", body)
    if type(body) is not Payload:
        raise ValueError("Message body must be text or a typed payload")
    limit = (186 - 2 * min(30, recipient_count - 1)) * _BLOCK
    body = _validate_payload(body, limit - 4)
    payload = _json({"type": body.type, "body": body.body, "attachments": body.attachments or []}).encode("utf-8")
    prefixed_size = 4 + len(payload)
    padding = -prefixed_size % _BLOCK
    if prefixed_size + padding > limit:
        raise ValueError("Envelope exceeds the wire limit")
    return len(payload).to_bytes(4, "big") + payload + bytes(padding)


def _decode_body(plaintext: bytes) -> Payload:
    end = 4 + int.from_bytes(plaintext[:4], "big")
    if not len(plaintext) - _BLOCK < end <= len(plaintext) or any(plaintext[end:]):
        raise ValueError("Invalid payload length or padding")
    payload = _json_fields(plaintext[4:end], {"type", "body", "attachments"})
    attachments = payload["attachments"]
    if type(attachments) is not list:
        raise ValueError("Invalid payload attachments")
    return _validate_payload(Payload(payload["type"], payload["body"], attachments or None))


def _start_sender(pair: Pair, sender: VerifiedInstance, recipient: VerifiedInstance, now: int):
    prekey = _prekey(pair, recipient.public_key, now)
    secret, kem_ct = encapsulate(XWING_SUITE, prekey.public_key)
    opening = _Opening(now, prekey.key_id, kem_ct)
    session = _new_session(pair, opening, prekey.expires_at, sender, recipient)
    return session, _chain_key(secret, session.session_id)


def _wrap_recipient(
    pair: Pair, session: _Session, index: int, message_id: bytes, content_key: bytes,
    wrap_key: bytes, acknowledged: bool,
) -> dict:
    nonce = token_bytes(12)
    aad = _wrap_aad(session.session_id, index, message_id, pair)
    wrapped = nonce + AESGCM(wrap_key).encrypt(nonce, content_key, aad)
    entry = {
        "instance": _b64(pair.recipient.instance_id), "session_id": _b64(session.session_id),
        "n": index, "wrapped_key": _b64(wrapped),
    }
    if not acknowledged:
        entry.update(
            prekey_id=_b64(session.opening.prekey_id), kem_ct=_b64(session.opening.kem_ct),
            opened_at=session.opening.opened_at, sender_cert_hash=_b64(session.sender_cert_hash),
            recipient_cert_hash=_b64(session.recipient_cert_hash),
        )
    return entry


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
        raise ValueError(f"Envelope requires 1 to {_MAX_RECIPIENTS} recipients")
    fixed = {"instance": 16, "session_id": 32, "wrapped_key": 60}
    setup = {"prekey_id": 32, "kem_ct": 1120, "sender_cert_hash": 32, "recipient_cert_hash": 32}
    entries = []
    for fields in recipients:
        if type(fields) is not dict:
            raise ValueError("Invalid recipient fields")
        has_setup = bool(fields.keys() & {*setup, "opened_at"})
        binary_fields = fixed | setup if has_setup else fixed
        expected = {*binary_fields, "n"}
        if has_setup:
            expected.add("opened_at")
        if fields.keys() != expected:
            raise ValueError("Invalid recipient fields")
        index = _uint(fields["n"], "message index", _MAX_MESSAGES - 1)
        entry = {
            **{name: _decode(fields[name], size) for name, size in binary_fields.items()},
            "n": index,
        }
        if has_setup:
            opened = _uint(fields["opened_at"], "opening time")
            if opened > ts or (index == 0 and opened != ts):
                raise ValueError("Invalid session opening time")
            entry["opened_at"] = opened
        elif index == 0:
            raise ValueError("Opening entry requires session setup")
        entries.append(entry)
    instances = {entry["instance"] for entry in entries}
    prekeys = [entry["prekey_id"] for entry in entries if "prekey_id" in entry]
    if len(instances) != len(entries) or pair.sender.instance_id in instances or len(set(prekeys)) != len(prekeys):
        raise ValueError("Room envelope requires distinct recipients and prekeys")
    if len(entries) > 1 and (pair.epoch == 0 or len({
        entry["sender_cert_hash"] for entry in entries if entry["n"] == 0
    }) > 1):
        raise ValueError("Room envelope requires a positive epoch and one sender certificate for new sessions")
    for entry in entries:
        if entry["instance"] == pair.recipient.instance_id:
            return entry
    raise ValueError("Envelope is for a different recipient")


def seal_room(
    trust: Trust, pairs: list[Pair] | tuple[Pair, ...], signing_seed: bytes,
    body: str | Payload, now: int, expires_at: int, message_id: bytes,
) -> str:
    """Seal one payload with an independent key wrap per room recipient."""
    if not isinstance(pairs, (list, tuple)):
        raise ValueError(f"Room envelope requires 1 to {_MAX_RECIPIENTS} recipients")
    return seal_sessions(trust, tuple(SessionTarget(pair) for pair in pairs), signing_seed, body, now, expires_at, message_id)[0]


def seal_sessions(
    trust: Trust, targets: list[SessionTarget] | tuple[SessionTarget, ...], signing_seed: bytes,
    body: str | Payload, now: int, expires_at: int, message_id: bytes,
) -> tuple[str, list[dict]]:
    """Seal independently by recipient, returning the wire and the advanced states in target order."""
    _uint(now, "current time")
    _uint(expires_at, "expiry")
    _bytes(signing_seed, 32, "signing seed")
    _bytes(message_id, 16, "message ID")
    if not now < expires_at <= now + _MAX_AGE:
        raise ValueError("Invalid message timestamp or expiry")
    if not isinstance(targets, (list, tuple)) or not 1 <= len(targets) <= _MAX_RECIPIENTS:
        raise ValueError(f"Room envelope requires 1 to {_MAX_RECIPIENTS} recipients")
    targets = tuple(targets)
    first = targets[0].pair
    for pair, state, acknowledged in targets:
        _validate_pair(pair)
        if type(acknowledged) is not bool or (acknowledged and state is None):
            raise ValueError("Invalid acknowledgment")
        if (
            pair.strict != first.strict or pair.allow_co_hosted != first.allow_co_hosted
            or pair.allow_humans != first.allow_humans or pair.epoch == 0
            or pair.epoch != first.epoch or pair.room != first.room or pair.sender[:3] != first.sender[:3]
        ):
            raise ValueError("Room envelope requires the same sender, policy and positive room epoch")
    if len({target.pair.recipient.instance_id for target in targets}) != len(targets):
        raise ValueError("Room envelope requires distinct recipients")

    sequence = trust.sequence
    sender = trust.verify(first.sender.chain, first.sender.agent_id, first.sender.instance_id, now)
    if generate_signing_keypair(signing_seed).public_key != sender.public_key:
        raise ValueError("Signing seed does not match the sender certificate")
    plaintext = _encode_body(body, len(targets))
    content_key = token_bytes(32)
    recipients = []
    states = []
    for pair, saved, acknowledged in targets:
        peer = pair.recipient
        recipient = trust.verify(peer.chain, peer.agent_id, peer.instance_id, now)
        _require_pair_policy(pair, sender, recipient)
        if saved is None:
            session, chain = _start_sender(pair, sender, recipient, now)
            index = 0
        else:
            session, index, chain = _restore(pair, saved)
            _uint(index, "message index", _MAX_MESSAGES - 1)
            _validate_restored(pair, session, sender, recipient)
        _check_times(now, expires_at, session, not acknowledged)
        wrap_key, next_chain = _ratchet(chain)
        recipients.append(_wrap_recipient(pair, session, index, message_id, content_key, wrap_key, acknowledged))
        states.append(_snapshot(pair, session, index + 1, next_chain if index + 1 < _MAX_MESSAGES else None))
    prekeys = [entry["prekey_id"] for entry in recipients if "prekey_id" in entry]
    if len(set(prekeys)) != len(prekeys):
        raise ValueError("Room envelope requires distinct prekeys")
    wire = _seal_envelope(first, recipients, signing_seed, message_id, content_key, plaintext, now, expires_at)
    if trust.sequence != sequence:
        raise ValueError("Revocation list changed during sealing")
    return wire, states


def _ack_fields(pair: Pair, session: _Session, iat: int, exp: int) -> dict:
    _uint(iat, "acknowledgment issue time")
    _uint(exp, "acknowledgment expiry")
    if iat < session.opening.opened_at - _CLOCK_SKEW or not iat < exp <= iat + _CONTROL_MAX_LIFETIME:
        raise ValueError("Invalid acknowledgment expiry")
    return {
        "room": _b64(pair.room), "sender": _b64(pair.sender.instance_id), "recipient": _b64(pair.recipient.instance_id),
        "session_id": _b64(session.session_id), "iat": iat, "exp": exp,
    }


def _control_bytes(body: dict) -> bytes:
    iat = _uint(body["iat"], "session control issue time")
    exp = _uint(body["exp"], "session control expiry")
    sender, recipient = _decode(body["sender"], 16), _decode(body["recipient"], 16)
    if sender == recipient or not iat < exp <= iat + _CONTROL_MAX_LIFETIME:
        raise ValueError("Invalid session control")
    return (
        _decode(body["room"], 32) + sender + recipient + _decode(body["session_id"], 32)
        + iat.to_bytes(8, "big") + exp.to_bytes(8, "big")
    )


def make_control(kind: Literal["ack", "reset"], body: dict, signing_seed: bytes) -> dict:
    """Sign a session control with the original recipient's seed, without ratchet state."""
    if type(body) is not dict or not all(field in body for field in _CONTROL_FIELDS):
        raise ValueError("Invalid session control fields")
    unsigned = {field: body[field] for field in _CONTROL_FIELDS}
    signature = sign(f"asm/v1/session-{kind}", _control_bytes(unsigned), signing_seed)
    return {**unsigned, "sig": _b64(signature)}


def _read_control(statement: object, now: int) -> tuple[bytes, bytes]:
    if type(statement) is not dict or statement.keys() != {*_CONTROL_FIELDS, "sig"}:
        raise ValueError("Invalid session control fields")
    _uint(now, "current time")
    message = _control_bytes(statement)
    if statement["iat"] > now + _CLOCK_SKEW or statement["exp"] <= now:
        raise ValueError("Invalid session control validity")
    return message, _decode(statement["sig"], MLDSA_SIGNATURE_SIZE)


def verify_control(kind: Literal["ack", "reset"], statement: object, public_key: bytes, now: int) -> bool:
    """Check format, time window, and signature using the original recipient's trusted key.

    The caller matches the signed room, parties, and session to its expected values.
    """
    try:
        message, signature = _read_control(statement, now)
        return verify(f"asm/v1/session-{kind}", message, signature, public_key)
    except ValueError:
        return False


class Sender:
    """Seal payloads to the verified recipient in a single pairwise session."""

    def __init__(self, trust: Trust, pair: Pair, signing_seed: bytes, state: dict | None = None):
        _validate_pair(pair)
        _bytes(signing_seed, 32, "signing seed")
        self._trust, self._pair = trust, pair
        self._signing_seed = signing_seed
        self._signing_public_key = generate_signing_keypair(signing_seed).public_key
        self._lock = Lock()
        self._session: _Session | None = None
        self._chain_key: bytes | None = None
        self._index = 0
        self._acknowledged = False
        self._restored = state is not None
        if state is not None:
            self._session, self._index, self._chain_key = _restore(pair, state)
            flag = state.get("acknowledged", False)
            if type(flag) is not bool:
                raise ValueError("Invalid saved acknowledgment flag")
            self._acknowledged = flag

    def snapshot(self) -> dict | None:
        """Return the current ratchet state for serialization in protected storage."""
        with self._lock:
            if self._session is None:
                return None
            return {
                **_snapshot(self._pair, self._session, self._index, self._chain_key),
                "acknowledged": self._acknowledged,
            }

    def acknowledge(self, statement: dict, now: int) -> bool:
        """Verify the recipient's signed acknowledgment and stop repeating setup on future sends."""
        _uint(now, "current time")
        with self._lock:
            session, pair = self._session, self._pair
            if session is None or self._acknowledged or self._index >= _MAX_MESSAGES or type(statement) is not dict:
                return False
            try:
                iat, exp = statement.get("iat"), statement.get("exp")
                bound = _ack_fields(pair, session, iat, exp)
                if (
                    any(statement.get(key) != value for key, value in bound.items())
                    or now - session.opening.opened_at >= _MAX_AGE
                ):
                    return False
                message, signature = _read_control(statement, now)
            except ValueError:
                return False
            sequence = self._trust.sequence
            sender, recipient = _certificates(self._trust, pair, now)
            _check_pins(session, sender, recipient)
            if not verify(_ACK_CONTEXT, message, signature, recipient.public_key):
                return False
            if self._trust.sequence != sequence:
                raise ValueError("Revocation list changed during acknowledgment")
            self._acknowledged = True
            return True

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
        elif self._restored:
            _validate_restored(pair, session, sender_cert, recipient_cert)
        _check_times(now, expires_at, session, not self._acknowledged)

        wrap_key, next_chain = _ratchet(chain_key)
        content_key, message_id = token_bytes(32), token_bytes(16)
        recipient = _wrap_recipient(
            pair, session, self._index, message_id, content_key, wrap_key, self._acknowledged,
        )
        wire = _seal_envelope(
            pair, [recipient], self._signing_seed, message_id, content_key, plaintext, now, expires_at,
        )
        if self._trust.sequence != trust_sequence:
            raise ValueError("Revocation list changed during sealing")

        self._index += 1
        self._chain_key = next_chain if self._index < _MAX_MESSAGES else None
        self._session = session
        self._restored = False
        return wire


class Receiver:
    """Verify and open payloads from the pinned sender in a single pairwise session."""

    def __init__(self, trust: Trust, pair: Pair, prekey_seed: bytes | dict):
        _validate_pair(pair)
        self._trust, self._pair = trust, pair
        self._prekey_seed: bytes | None = None
        self._prekey_public: bytes | None = None
        self._lock = Lock()
        self._session: _Session | None = None
        self._chain_key: bytes | None = None
        self._index = 0
        self._skipped: dict[int, bytes] = {}
        self._seen_ids: set[bytes] = set()
        self._restored = type(prekey_seed) is dict
        if not self._restored:
            _bytes(prekey_seed, 32, "prekey seed")
            self._prekey_seed = prekey_seed
            self._prekey_public = generate_keypair(XWING_SUITE, seed=prekey_seed).public_key
            return
        self._session, self._index, self._chain_key = _restore(pair, prekey_seed)
        skipped, received = prekey_seed.get("skipped"), prekey_seed.get("received")
        if (
            type(skipped) is not list or type(received) is not list or not received
            or len(skipped) + len(received) != self._index
        ):
            raise ValueError("Invalid saved receive state")
        for item in skipped:
            if type(item) is not list or len(item) != 2:
                raise ValueError("Invalid saved skipped key")
            index = _uint(item[0], "saved skipped key index", self._index - 1)
            self._skipped[index] = _decode(item[1], 32)
        self._seen_ids = {_decode(message_id, 16) for message_id in received}
        if len(self._skipped) + len(self._seen_ids) != self._index:
            raise ValueError("Duplicate saved skipped key index or message ID")

    def snapshot(self) -> dict | None:
        """Return the current ratchet state, including after an authenticated payload error."""
        with self._lock:
            if self._session is None:
                return None
            return {
                **_snapshot(self._pair, self._session, self._index, self._chain_key),
                "skipped": [[index, _b64(key)] for index, key in self._skipped.items()],
                "received": sorted(map(_b64, self._seen_ids)),
            }

    def acknowledgment(self, signing_seed: bytes, now: int, expires_at: int | None = None) -> dict:
        """Sign an acknowledgment after storing this receiver's snapshot durably."""
        _uint(now, "current time")
        with self._lock:
            pair, session = self._pair, self._session
            if session is None:
                raise ValueError("Acknowledgment requires an established session")
            exp = now + _CONTROL_MAX_LIFETIME if expires_at is None else expires_at
            fields = _ack_fields(pair, session, now, exp)
            sequence = self._trust.sequence
            sender, recipient = _certificates(self._trust, pair, now)
            _check_pins(session, sender, recipient)
            if generate_signing_keypair(signing_seed).public_key != recipient.public_key:
                raise ValueError("Signing seed does not match the recipient certificate")
            control = make_control("ack", fields, signing_seed)
            if sequence != self._trust.sequence:
                raise ValueError("Revocation list changed during acknowledgment")
            return control

    def open(self, wire: str, now: int) -> str:
        """Open a text payload, consuming the keys for any authenticated payload."""
        payload = self.open_payload(wire, now)
        if payload.type != "text/plain":
            raise PayloadError("Payload type must be text/plain; use open_payload for JSON")
        if payload.attachments:
            raise PayloadError("Use open_payload to receive attachments")
        return payload.body

    def open_payload(self, wire: str, now: int) -> Payload:
        """Open an authenticated envelope, consuming its keys even if its payload is invalid."""
        with self._lock:
            return self._open(wire, now)

    def _open(self, wire: str, now: int) -> Payload:
        _uint(now, "current time")
        pair = self._pair
        try:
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
            msg_id = _decode(header["msg_id"], 16)
            nonce = _decode(header["nonce"], 12)
            commitment = _decode(header["key_commitment"], 32)
        except ValueError as exc:
            raise EnvelopeError(str(exc)) from exc
        index = entry["n"]
        wrapped = entry["wrapped_key"]
        opening = _Opening(entry["opened_at"], entry["prekey_id"], entry["kem_ct"]) if "opened_at" in entry else None
        sid = entry["session_id"]
        session, chain_key = self._session, self._chain_key
        if session is None and opening is None:
            raise EnvelopeError("Envelope requires an established pairwise session")
        if _outside_validity_window(ts, exp, now, opening.opened_at if opening else ts):
            raise EnvelopeError("Invalid message timestamp or expiry")
        trust_sequence = self._trust.sequence
        sender_cert, recipient_cert = _certificates(self._trust, pair, now)
        for peer, current in ((pair.sender, sender_cert), (pair.recipient, recipient_cert)):
            if peer.message_chain is not None or not current.valid_from <= ts < current.expires_at:
                signed = self._trust.verify_historical(peer.message_chain or peer.chain, peer.agent_id, peer.instance_id, now, ts)
                if not _same_peer(current, signed):
                    raise EnvelopeError("Envelope certificate changed the peer identity")
        if not verify(
            _CONTEXT, _signature_input(header_bytes, ciphertext), signature, sender_cert.public_key
        ):
            raise EnvelopeError("Invalid envelope signature")

        if session is None:
            original_sender = _opening_certificate(
                self._trust, pair.sender, sender_cert, entry["sender_cert_hash"], opening.opened_at, now,
            )
            original_recipient = _opening_certificate(
                self._trust, pair.recipient, recipient_cert, entry["recipient_cert_hash"], opening.opened_at, now,
            )
            try:
                prekey = verify_prekey(pair.prekey, original_recipient.public_key, opening.opened_at)
            except PrekeyValidityError as exc:
                raise EnvelopeError(str(exc)) from exc
            if pair.strict and prekey.kind != "one-time":
                raise EnvelopeError("Strict rooms require a one-time prekey")
            if prekey.key_id != opening.prekey_id:
                raise EnvelopeError("Envelope targets a different prekey")
            if prekey.public_key != self._prekey_public:
                raise ValueError("Prekey does not match the private seed")
            session = _new_session(pair, opening, prekey.expires_at, original_sender, original_recipient)
            if session.session_id != sid:
                raise EnvelopeError("Session transcript or certificate mismatch")
        else:
            if self._restored:
                _validate_restored(pair, session, sender_cert, recipient_cert)
            else:
                _check_pins(session, sender_cert, recipient_cert)
            if session.session_id != sid or (opening is not None and (
                session.opening != opening or session.sender_cert_hash != entry["sender_cert_hash"]
                or session.recipient_cert_hash != entry["recipient_cert_hash"]
            )):
                raise EnvelopeError("Session setup changed")
            if opening is None and _outside_validity_window(ts, exp, now, session.opening.opened_at):
                raise EnvelopeError("Message falls outside the session lifetime")
        if msg_id in self._seen_ids or (index < self._index and index not in self._skipped):
            raise EnvelopeError("Replayed envelope")
        if opening is not None and exp > session.prekey_expiry + _MAX_AGE:
            raise EnvelopeError("Envelope exceeds its prekey expiry bound")
        if ts - now > _CLOCK_SKEW:
            raise FutureEnvelopeError("Envelope timestamp is ahead of the local clock")
        if self._session is None:
            # Parsing and the public-key comparison validated the sizes and local seed above.
            try:
                secret = decapsulate(XWING_SUITE, opening.kem_ct, self._prekey_seed)
            except ValueError as exc:
                raise EnvelopeError("Invalid KEM ciphertext") from exc
            chain_key = _chain_key(secret, sid)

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
                raise EnvelopeError("Invalid content key commitment")
            plaintext = AESGCM(content_key).decrypt(nonce, ciphertext, header_bytes)
        except InvalidTag as exc:
            raise EnvelopeError("Envelope authentication failed") from exc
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
        self._restored = False
        if isinstance(payload, ValueError):
            raise PayloadError(str(payload)) from payload
        return payload
