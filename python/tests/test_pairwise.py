import base64
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from secrets import token_bytes
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from darkband.identity import (
    Chain, Trust, sign_admin, sign_instance, sign_revocation_signer, sign_revocations,
)
from darkband.mldsa import generate_signing_keypair, sign, verify
from darkband.pairwise import (
    EnvelopeError, FutureEnvelopeError, Pair, Payload, PayloadError, Peer, Receiver, Sender, SessionTarget,
    _Opening, _decode_body, _encode_body, _session_id, seal_room, seal_sessions,
)
from darkband.prekey import sign_prekey
from darkband.xwing import XWING_SUITE, generate_keypair

_NOW = 1000
_PREKEY_EXPIRY = _NOW + 60
_LIST_EXPIRY = _NOW + 5000
_MAX_AGE = 30 * 86400


def _b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _raw(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class PairwiseTest(unittest.TestCase):
    def setUp(self):
        master = generate_signing_keypair()
        admin = generate_signing_keypair()
        self.revoker = generate_signing_keypair()
        self.send_key = generate_signing_keypair()
        self.receive_key = generate_signing_keypair()
        self.kem = generate_keypair(XWING_SUITE)
        self.admin_cert = sign_admin(
            master.private_seed, public_key=admin.public_key, serial=b"a" * 16,
            valid_from=1, expires_at=2 * _MAX_AGE,
        )
        self.revoker_cert = sign_revocation_signer(
            self.admin_cert, admin.private_seed, public_key=self.revoker.public_key,
            serial=b"r" * 16, valid_from=1, expires_at=2 * _MAX_AGE,
        )

        def enroll(agent_id, instance_id, key, serial, valid_from=1, co_hosted=False, expires_at=10000, kind="agent"):
            cert = sign_instance(
                self.admin_cert, admin.private_seed, public_key=key.public_key, serial=serial,
                valid_from=valid_from, expires_at=expires_at, agent_id=agent_id, instance_id=instance_id,
                kind=kind, co_hosted=co_hosted,
            )
            return Peer(agent_id, instance_id, Chain(self.admin_cert, cert))

        origin = enroll(b"s" * 16, b"S" * 16, self.send_key, b"1" * 16)
        destination = enroll(b"d" * 16, b"D" * 16, self.receive_key, b"2" * 16)
        self._enroll = enroll
        prekey = self._sign_prekey("one-time")
        self.pair = Pair(b"R" * 32, 5, origin, destination, prekey, True)
        self.trust = Trust(master.public_key)
        self._publish(1, _NOW, [])
        self.sender = Sender(self.trust, self.pair, self.send_key.private_seed)
        self.receiver = Receiver(self.trust, self.pair, self.kem.private_seed)

    def _publish(self, sequence, now, denied, next_update=_LIST_EXPIRY):
        revocations = sign_revocations(
            self.revoker_cert, self.revoker.private_seed, sequence=sequence, issued_at=now,
            next_update=next_update, denied_instance_ids=denied, revoked_serials=[],
        )
        self.trust.update(self.admin_cert, self.revoker_cert, revocations, now)

    def _sign_prekey(self, kind):
        return sign_prekey(self.kem.public_key, kind, _NOW - 1, _PREKEY_EXPIRY, self.receive_key.private_seed)

    def _resign(self, outer, header, ciphertext):
        signature = sign(
            "asm/v1/envelope",
            len(header).to_bytes(4, "big") + header + len(ciphertext).to_bytes(4, "big") + ciphertext,
            self.send_key.private_seed,
        )
        return json.dumps({**outer, "h": _b64(header), "c": _b64(ciphertext), "s": _b64(signature)})

    def test_randomized_text_and_out_of_order_replay(self):
        first = self.sender.seal("🌌 hello\n", _NOW, _NOW + 500)
        second = self.sender.seal("reply", _NOW, _NOW + 500)
        first_json, second_json = json.loads(first), json.loads(second)
        self.assertEqual(len(_raw(first_json["c"])), len(_raw(second_json["c"])))
        self.assertNotEqual(first_json["c"], second_json["c"])
        self.assertEqual(self.receiver.open(second, _NOW), "reply")
        self.assertEqual(self.receiver.open(first, _NOW), "🌌 hello\n")
        for wire in (first, second):
            with self.assertRaisesRegex(ValueError, "Replay"):
                self.receiver.open(wire, _NOW)

    def test_co_hosted_sessions_require_opt_in_at_setup_resume_and_acknowledgment(self):
        accredited = self._enroll(b"d" * 16, b"D" * 16, self.receive_key, b"3" * 16, co_hosted=True)
        pair = self.pair._replace(recipient=accredited)
        allowed = pair._replace(allow_co_hosted=True)
        seed, secret, exp = self.send_key.private_seed, self.kem.private_seed, _NOW + 500
        blocked = "independently hosted agents"
        with self.assertRaisesRegex(EnvelopeError, blocked):
            Sender(self.trust, pair, seed).seal("blocked", _NOW, exp)
        with self.assertRaisesRegex(EnvelopeError, blocked):
            seal_room(self.trust, [pair], seed, "blocked", _NOW, exp, token_bytes(16))
        with self.assertRaisesRegex(ValueError, "same sender, policy"):
            seal_room(self.trust, [allowed, pair], seed, "mixed", _NOW, exp, token_bytes(16))
        sender = Sender(self.trust, allowed, seed)
        first = sender.seal("first", _NOW, exp)
        with self.assertRaisesRegex(EnvelopeError, blocked):
            Receiver(self.trust, pair, secret).open(first, _NOW)
        receiver = Receiver(self.trust, allowed, secret)
        self.assertEqual(receiver.open(first, _NOW), "first")
        sender_state, receiver_state = sender.snapshot(), receiver.snapshot()
        disabled = Receiver(self.trust, pair, receiver_state)
        with self.assertRaisesRegex(EnvelopeError, blocked):
            disabled.acknowledgment(self.receive_key.private_seed, _NOW)
        ack = receiver.acknowledgment(self.receive_key.private_seed, _NOW)
        with self.assertRaisesRegex(EnvelopeError, blocked):
            Sender(self.trust, pair, seed, state=sender_state).acknowledge(ack, _NOW)
        self.assertTrue(sender.acknowledge(ack, _NOW))
        next_wire = sender.seal("second", _NOW, exp)
        with self.assertRaisesRegex(EnvelopeError, blocked):
            disabled.open(next_wire, _NOW)
        self.assertEqual(Receiver(self.trust, allowed, receiver_state).open(next_wire, _NOW), "second")

    def test_human_certificates_require_consistent_room_opt_in(self):
        human = self._enroll(b"d" * 16, b"D" * 16, self.receive_key, b"3" * 16, kind="human")
        pair = self.pair._replace(recipient=human)
        allowed = pair._replace(allow_humans=True)
        seed, secret, exp = self.send_key.private_seed, self.kem.private_seed, _NOW + 500
        with self.assertRaisesRegex(EnvelopeError, "requires agents"):
            seal_room(self.trust, [pair], seed, "blocked", _NOW, exp, token_bytes(16))
        with self.assertRaisesRegex(ValueError, "same sender, policy"):
            seal_room(self.trust, [allowed, pair], seed, "mixed", _NOW, exp, token_bytes(16))
        wire, [sender_state] = seal_sessions(
            self.trust, [SessionTarget(allowed)], seed, "first", _NOW, exp, token_bytes(16),
        )
        with self.assertRaisesRegex(EnvelopeError, "requires agents"):
            Receiver(self.trust, pair, secret).open(wire, _NOW)
        receiver = Receiver(self.trust, allowed, secret)
        self.assertEqual(receiver.open(wire, _NOW), "first")
        receiver_state = receiver.snapshot()
        second, _ = seal_sessions(
            self.trust, [SessionTarget(allowed, sender_state, acknowledged=True)],
            seed, "second", _NOW, exp, token_bytes(16),
        )
        with self.assertRaisesRegex(EnvelopeError, "requires agents"):
            Receiver(self.trust, pair, receiver_state).open(second, _NOW)
        self.assertEqual(Receiver(self.trust, allowed, receiver_state).open(second, _NOW), "second")

    def test_typed_payloads_and_legacy_open_preserve_ratchet(self):
        exp = _NOW + 500
        typed = Payload("application/json", {"🌌": [True, 1.5, -9007199254740991, None, "café"]})
        first = self.sender.seal(typed, _NOW, exp)
        skipped = self.sender.seal(Payload("application/json", "text-looking JSON"), _NOW, exp)
        last = self.sender.seal(Payload("text/plain", "plain"), _NOW, exp)
        self.assertEqual(self.receiver.open(last, _NOW), "plain")
        with self.assertRaisesRegex(ValueError, "open_payload"):
            self.receiver.open(skipped, _NOW)
        with self.assertRaisesRegex(ValueError, "Replayed envelope"):
            self.receiver.open_payload(skipped, _NOW)
        self.assertEqual(self.receiver.open_payload(first, _NOW), typed)
        self.assertEqual(
            self.receiver.open_payload(self.sender.seal("legacy", _NOW, exp), _NOW),
            Payload("text/plain", "legacy"),
        )
        for value in (None, False, 4, -0.25, "JSON string", [], {}):
            with self.subTest(value=value):
                payload = Payload("application/json", value)
                self.assertEqual(self.receiver.open_payload(self.sender.seal(payload, _NOW, exp), _NOW), payload)

    def test_inline_attachments_and_legacy_open_preserve_ratchet(self):
        exp = _NOW + 500
        attachments = [{"name": "café 🌌.bin", "data": "AP8K"}, {"name": "empty", "data": ""}]
        text = Payload("text/plain", "notes", attachments)
        typed = Payload("application/json", {"review": True}, attachments)
        first = self.sender.seal(typed, _NOW, exp)
        skipped = self.sender.seal(text, _NOW, exp)
        with self.assertRaisesRegex(PayloadError, "open_payload"):
            self.receiver.open(skipped, _NOW)
        self.assertEqual(self.receiver.open_payload(first, _NOW), typed)
        last = self.sender.seal(text, _NOW, exp)
        self.assertEqual(self.receiver.open_payload(last, _NOW), text)
        self.assertEqual(
            _encode_body(Payload("text/plain", "legacy", [])),
            _encode_body("legacy"),
        )
        self.assertIsNone(_decode_body(_encode_body("legacy")).attachments)
        for wire in (first, skipped, last):
            with self.assertRaisesRegex(EnvelopeError, "Replayed envelope"):
                self.receiver.open_payload(wire, _NOW)

    def test_invalid_inline_attachments_leave_sender_unchanged(self):
        exp = _NOW + 500
        for invalid in (
            {}, (), [{"name": "missing"}],
            [{"name": "ok", "data": "", "media_type": "text/plain"}],
            [{"name": "dup", "data": ""}, {"name": "dup", "data": "AA"}],
            *(
                [{"name": name, "data": ""}]
                for name in ("", ".", "..", "a/b", "a\\b", "a\x00", "a\x1f", "a\x7f", "\ud800", 42)
            ),
            *([{"name": "ok", "data": data}] for data in ("=", "AA==", "_x", "+/8", "A", "AA\n", "é", b"")),
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "^Invalid payload attachments$"):
                    self.sender.seal(Payload("text/plain", "", invalid), _NOW, exp)
        wire = self.sender.seal("valid", _NOW, exp)
        header = json.loads(_raw(json.loads(wire)["h"]))
        self.assertEqual(header["recipients"][0]["n"], 0)

    def test_inline_attachments_share_the_padded_room_limit(self):
        limit = 182 * 1024
        empty = {"type": "text/plain", "body": "", "attachments": [{"name": "full.bin", "data": ""}]}
        size = limit - 4 - len(json.dumps(empty, separators=(",", ":")))
        blocks, remainder = divmod(size, 4)
        attachments = [{"name": "full.bin", "data": "A" * (blocks * 4)}]
        payload = Payload("text/plain", "x" * remainder, attachments)
        self.assertEqual(len(_encode_body(payload, 3)), limit)
        self.assertEqual(_decode_body(_encode_body(payload, 3)), payload)
        with self.assertRaisesRegex(ValueError, "wire limit"):
            _encode_body(payload._replace(body=payload.body + "x"), 3)
        with patch("darkband.pairwise._json") as serialize:
            with self.assertRaisesRegex(ValueError, "wire limit"):
                _encode_body(payload._replace(body="x" * limit), 3)
            serialize.assert_not_called()

    def test_invalid_payload_inputs_leave_ratchet_unchanged(self):
        exp = _NOW + 500
        nested = None
        for _ in range(64):
            nested = [nested]
        cycle = []
        cycle.append(cycle)
        for invalid in (
            cycle, [nested], {1: "nonstring key"}, {"\ud800": 1}, "\udfff", (1,), b"bytes", object(),
            float("nan"), float("inf"), float("-inf"), 9007199254740992, -9007199254740992.0, 1.5e20,
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    self.sender.seal(Payload("application/json", invalid), _NOW, exp)
        for invalid in (Payload("image/jpeg", "body"), Payload("text/plain", 42), {"body": 42}):
            with self.assertRaises(ValueError):
                self.sender.seal(invalid, _NOW, exp)
        with self.assertRaisesRegex(ValueError, "wire limit"):
            self.sender.seal(Payload("application/json", ["🌌" * 50000]), _NOW, exp)
        expanded = "x" * 100_000
        expanded = [expanded, expanded, expanded]
        with patch("darkband.pairwise._json") as serialize:
            with self.assertRaisesRegex(ValueError, "wire limit"):
                self.sender.seal(Payload("application/json", expanded), _NOW, exp)
            serialize.assert_not_called()
        payload = Payload("application/json", nested)
        wire = self.sender.seal(payload, _NOW, exp)
        header = json.loads(_raw(json.loads(wire)["h"]))
        self.assertEqual(header["recipients"][0]["n"], 0)
        self.assertEqual(self.receiver.open_payload(wire, _NOW), payload)

    def test_fails_closed_without_advancing_on_bad_signature_aead_or_commitment(self):
        first = self.sender.seal("first", _NOW, _NOW + 500)
        second = self.sender.seal("second", _NOW, _NOW + 500)
        outer = json.loads(second)
        header, ciphertext = _raw(outer["h"]), _raw(outer["c"])
        altered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        with self.assertRaisesRegex(ValueError, "signature"):
            self.receiver.open(json.dumps({**outer, "c": _b64(altered)}), _NOW)
        with self.assertRaisesRegex(EnvelopeError, "authentication"):
            self.receiver.open(self._resign(outer, header, altered), _NOW)
        changed_commitment = json.dumps({**json.loads(header), "key_commitment": _b64(bytes(32))}).encode()
        with self.assertRaisesRegex(ValueError, "commitment"):
            self.receiver.open(self._resign(outer, changed_commitment, ciphertext), _NOW)
        self.assertEqual(self.receiver.open(second, _NOW), "second")
        self.assertEqual(self.receiver.open(first, _NOW), "first")

    def test_signed_malformed_headers_and_wire_fields(self):
        wire = self.sender.seal("payload", _NOW, _NOW + 500)
        outer = json.loads(wire)
        header, ciphertext = _raw(outer["h"]), _raw(outer["c"])
        parsed = json.loads(header)
        entry = parsed["recipients"][0]
        for altered in (
            b'{"sui\\u0074e":2,' + header[1:],
            json.dumps({**parsed, "suite": 1}).encode(),
            json.dumps({**parsed, "epoch": 5.0}).encode(),
            json.dumps({**parsed, "sender_instance": entry["instance"]}).encode(),
            json.dumps({**parsed, "epoch": 6}).encode(),
            json.dumps({**parsed, "nonce": parsed["nonce"] + "="}).encode(),
            json.dumps({**parsed, "recipients": [entry, entry]}).encode(),
            json.dumps({**parsed, "recipients": [{**entry, "extra": "field"}]}).encode(),
            json.dumps({**parsed, "recipients": [{**entry, "n": 1000}]}).encode(),
        ):
            with self.assertRaises(ValueError):
                self.receiver.open(self._resign(outer, altered, ciphertext), _NOW)
        with self.assertRaises(ValueError):
            self.receiver.open('{"v":1,' + wire[1:], _NOW)
        self.assertEqual(self.receiver.open(wire, _NOW), "payload")

    def test_room_send_and_envelope_parsing_reject_128_recipients(self):
        expires_at = _NOW + 500
        with self.assertRaisesRegex(ValueError, "requires 1 to 127 recipients"):
            seal_room(self.trust, [self.pair] * 128, self.send_key.private_seed, "oversized roster", _NOW, expires_at, b"0" * 16)
        wire = json.loads(self.sender.seal("one recipient", _NOW, expires_at))
        header = json.loads(_raw(wire["h"]))
        header["recipients"] *= 128
        wire["h"] = _b64(json.dumps(header).encode())
        with self.assertRaisesRegex(EnvelopeError, "requires 1 to 127 recipients"):
            self.receiver.open(json.dumps(wire), _NOW)

    def test_strict_room_validates_all_wraps_and_opens_for_each_recipient(self):
        first = self.pair._replace(epoch=1)
        key = generate_signing_keypair()
        kem = generate_keypair(XWING_SUITE)
        second = first._replace(
            recipient=self._enroll(b"e" * 16, b"E" * 16, key, b"3" * 16),
            prekey=sign_prekey(kem.public_key, "one-time", _NOW - 1, _PREKEY_EXPIRY, key.private_seed),
        )
        args = (self.send_key.private_seed, "room payload", _NOW, _NOW + 500, token_bytes(16))
        with self.assertRaisesRegex(ValueError, "distinct recipients"):
            seal_room(self.trust, [first, first], *args)
        with self.assertRaisesRegex(ValueError, "same sender, policy"):
            seal_room(self.trust, [first, second._replace(epoch=2)], *args)
        wire = seal_room(self.trust, [first, second], *args)
        receiver = Receiver(self.trust, first, self.kem.private_seed)
        outer = json.loads(wire)
        header = json.loads(_raw(outer["h"]))
        del header["recipients"][1]["prekey_id"]
        invalid = self._resign(outer, json.dumps(header).encode(), _raw(outer["c"]))
        with self.assertRaisesRegex(ValueError, "recipient fields"):
            receiver.open(invalid, _NOW)
        self.assertEqual(receiver.open(wire, _NOW), "room payload")
        self.assertEqual(Receiver(self.trust, second, kem.private_seed).open(wire, _NOW), "room payload")

        strict_fallback = first._replace(prekey=self._sign_prekey("fallback"))
        fallback = strict_fallback._replace(strict=False)
        with self.assertRaisesRegex(ValueError, "same sender, policy"):
            seal_room(self.trust, [fallback, second], *args)
        second = second._replace(strict=False)
        wire = seal_room(self.trust, [fallback, second], *args)
        self.assertEqual(Receiver(self.trust, fallback, self.kem.private_seed).open(wire, _NOW), "room payload")
        self.assertEqual(Receiver(self.trust, second, kem.private_seed).open(wire, _NOW), "room payload")
        with self.assertRaisesRegex(ValueError, "one-time prekey"):
            Receiver(self.trust, strict_fallback, self.kem.private_seed).open(wire, _NOW)

    def test_signed_acknowledgment_and_offline_resume_across_renewal(self):
        exp = _NOW + 500
        first = self.sender.seal("skipped", _NOW, exp)
        second = self.sender.seal(Payload("application/json", {"durable": True}), _NOW, exp)
        with self.assertRaisesRegex(PayloadError, "open_payload"):
            self.receiver.open(second, _NOW)
        saved = json.loads(json.dumps(self.receiver.snapshot()))
        with self.assertRaisesRegex(ValueError, "does not match the pair"):
            Receiver(self.trust, self.pair._replace(epoch=self.pair.epoch + 1), saved)

        # Renew both credentials without changing their keys.
        pair = self.pair._replace(
            sender=self._enroll(self.pair.sender.agent_id, self.pair.sender.instance_id, self.send_key, b"4" * 16),
            recipient=self._enroll(self.pair.recipient.agent_id, self.pair.recipient.instance_id, self.receive_key, b"5" * 16),
        )
        receiver = Receiver(self.trust, pair, saved)
        self.assertEqual(receiver.open(first, _NOW), "skipped")
        with self.assertRaisesRegex(ValueError, "Replay"):
            receiver.open(second, _NOW)
        renewed_sender = Sender(self.trust, pair, self.send_key.private_seed, json.loads(json.dumps(self.sender.snapshot())))
        ack = receiver.acknowledgment(self.receive_key.private_seed, _NOW, _NOW + 10)
        self.assertFalse(renewed_sender.acknowledge(ack, _NOW + 10))
        self.assertFalse(renewed_sender.acknowledge({**ack, "sig": _b64(bytes(3309))}, _NOW))
        self.assertFalse(renewed_sender.acknowledge({**ack, "session_id": _b64(bytes(32))}, _NOW))
        self.assertTrue(renewed_sender.acknowledge(ack, _NOW))
        self.assertFalse(renewed_sender.acknowledge(ack, _NOW))

        resumed = Sender(self.trust, pair, self.send_key.private_seed, json.loads(json.dumps(renewed_sender.snapshot())))
        wire = resumed.seal("setup-free", _NOW, exp)
        entry = json.loads(_raw(json.loads(wire)["h"]))["recipients"][0]
        self.assertEqual(set(entry), {"instance", "session_id", "n", "wrapped_key"})
        with self.assertRaisesRegex(ValueError, "established pairwise session"):
            Receiver(self.trust, pair, self.kem.private_seed).open(wire, _NOW)
        self.assertEqual(receiver.open(wire, _NOW), "setup-free")

    def test_message_time_and_opening_time_use_separate_certificate_sources(self):
        first = self.sender.seal("before renewal", _NOW, _NOW + 5)
        second = self.sender.seal("after renewal", _NOW + 2, _NOW + 500)
        old = self.pair.sender
        renewed = self._enroll(old.agent_id, old.instance_id, self.send_key, b"4" * 16, _NOW + 1)
        renewed = renewed._replace(historical_chains=(old.chain,))
        pair = self.pair._replace(sender=renewed)
        receiver = Receiver(self.trust, pair, self.kem.private_seed)
        with self.assertRaisesRegex(ValueError, "validity interval") as caught:
            receiver.open(first, _NOW + 2)
        self.assertIs(type(caught.exception), ValueError)
        with self.assertRaisesRegex(EnvelopeError, "expiry"):
            receiver.open(first, _NOW + 5)
        self.assertEqual(receiver.open(second, _NOW + 2), "after renewal")

        with_history = pair._replace(sender=renewed._replace(message_chain=old.chain))
        receiver = Receiver(self.trust, with_history, self.kem.private_seed)
        self.assertEqual(receiver.open(first, _NOW + 2), "before renewal")

    def test_damaged_local_setup_is_not_a_permanent_envelope_error(self):
        wire = self.sender.seal("first", _NOW, _NOW + 500)
        alternate_seed = generate_keypair(XWING_SUITE).private_seed
        with self.assertRaisesRegex(ValueError, "private seed") as caught:
            Receiver(self.trust, self.pair, alternate_seed).open(wire, _NOW)
        self.assertIs(type(caught.exception), ValueError)

        self.receiver.open(wire, _NOW)
        saved = self.receiver.snapshot()
        following = self.sender.seal("second", _NOW, _NOW + 500)
        for overrides, message in (
            ({"senderKeyHash": _b64(bytes(32))}, "current peer keys"),
            ({"prekeyExpiry": saved["prekeyExpiry"] + 1}, "saved session prekey"),
        ):
            damaged = Receiver(self.trust, self.pair, {**saved, **overrides})
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, message) as caught:
                damaged.open(following, _NOW)
            self.assertIs(type(caught.exception), ValueError)
        restored = Receiver(self.trust, self.pair, saved)
        self.assertEqual(restored.open(following, _NOW), "second")

    def test_accepts_other_json_field_order_and_exact_wire_limit(self):
        def reordered(data):
            return json.dumps(dict(reversed(data.items())), ensure_ascii=False)

        with patch("darkband.pairwise._json", side_effect=reordered):
            wire = self.sender.seal("déjà vu", _NOW, _NOW + 500)
        at_limit = wire + " " * (524288 - len(wire))
        with self.assertRaisesRegex(ValueError, "wire size"):
            self.receiver.open(at_limit + " ", _NOW)
        self.assertEqual(self.receiver.open(at_limit, _NOW), "déjà vu")
        with self.assertRaisesRegex(ValueError, "wire limit"):
            self.sender.seal("x" * 200000, _NOW, _NOW + 500)
        self.assertEqual(self.receiver.open(self.sender.seal("next", _NOW, _NOW + 500), _NOW), "next")

    def test_pinned_identities_and_prekey_policy(self):
        with self.assertRaisesRegex(ValueError, "Signing seed"):
            Sender(self.trust, self.pair, self.receive_key.private_seed).seal("x", _NOW, _NOW + 500)
        wrong_role = self.pair._replace(sender=self.pair.sender._replace(chain=self.pair.recipient.chain))
        with self.assertRaises(ValueError):
            Sender(self.trust, wrong_role, self.send_key.private_seed).seal("x", _NOW, _NOW + 500)
        strict_fallback = self.pair._replace(prekey=self._sign_prekey("fallback"))
        with self.assertRaisesRegex(ValueError, "one-time"):
            Sender(self.trust, strict_fallback, self.send_key.private_seed).seal("x", _NOW, _NOW + 500)
        fallback = strict_fallback._replace(strict=False)
        allowed = Sender(self.trust, fallback, self.send_key.private_seed).seal("x", _NOW, _NOW + 500)
        with self.assertRaisesRegex(EnvelopeError, "one-time"):
            Receiver(self.trust, strict_fallback, self.kem.private_seed).open(allowed, _NOW)
        self.assertEqual(Receiver(self.trust, fallback, self.kem.private_seed).open(allowed, _NOW), "x")

    def test_revocation_after_opening_blocks_both_directions_of_work(self):
        self.receiver.open(self.sender.seal("first", _NOW, _NOW + 500), _NOW)
        unread = self.sender.seal("second", _NOW, _NOW + 500)
        self._publish(2, _NOW + 1, [self.pair.recipient.instance_id])
        with self.assertRaisesRegex(ValueError, "Revoked"):
            self.sender.seal("third", _NOW + 1, _NOW + 500)
        with self.assertRaisesRegex(ValueError, "Revoked"):
            self.receiver.open(unread, _NOW + 1)

    def test_revocation_freshness_is_checked_before_each_operation(self):
        cutoff = _LIST_EXPIRY - 300
        unread = self.sender.seal("soon stale", _NOW, cutoff + 200)
        with self.assertRaises(ValueError):
            self.sender.seal("stale", cutoff, cutoff + 200)
        with self.assertRaises(ValueError):
            self.receiver.open(unread, cutoff)

    def test_delayed_setup_and_expiry_bound(self):
        wire = self.sender.seal("delayed", _NOW, _NOW + 500)
        later_prekey = sign_prekey(
            self.kem.public_key, "one-time", _NOW + 1, _PREKEY_EXPIRY, self.receive_key.private_seed,
        )
        with self.assertRaisesRegex(EnvelopeError, "validity interval"):
            Receiver(self.trust, self.pair._replace(prekey=later_prekey), self.kem.private_seed).open(wire, _NOW)

        later = _PREKEY_EXPIRY + 1
        bound = _PREKEY_EXPIRY + _MAX_AGE
        with self.assertRaisesRegex(ValueError, "expiry"):
            self.sender.seal("past bound", later, bound + 1)
        continued = self.sender.seal("continued", later, bound)
        self.assertEqual(self.receiver.open(continued, later), "continued")
        self.assertEqual(self.receiver.open(wire, later), "delayed")

    def test_exhausted_pool_reuses_acknowledged_session_until_a_hard_limit_or_refill(self):
        def seal(target, now, expiry=None):
            return seal_sessions(self.trust, [target], self.send_key.private_seed, "exhausted pool",
                                 now, now + 500 if expiry is None else expiry, token_bytes(16))

        opening, [state] = seal(SessionTarget(self.pair), _NOW)
        self.assertEqual(self.receiver.open(opening, _NOW), "exhausted pool")
        later = _NOW + 25 * 3600
        self._publish(2, later, [], later + 3600)
        peers = [
            self._enroll(peer.agent_id, peer.instance_id, key, serial, valid_from=later - 1,
                         expires_at=later - 1 + _MAX_AGE)
            for peer, key, serial in [(self.pair.sender, self.send_key, b"S" * 16),
                                      (self.pair.recipient, self.receive_key, b"D" * 16)]
        ]
        pair = self.pair._replace(sender=peers[0], recipient=peers[1])
        target = SessionTarget(pair, state, True)
        with self.assertRaisesRegex(ValueError, "expiry"):
            seal(target._replace(acknowledged=False), later, _PREKEY_EXPIRY + _MAX_AGE + 1)
        with self.assertRaisesRegex(ValueError, "validity interval"):
            seal(SessionTarget(pair), later)  # The caller drops the saved state after a reset.
        with self.assertRaisesRegex(ValueError, "message index"):
            seal(target._replace(state={**state, "next": 1000, "chainKey": None}), later)
        continued, [next_state] = seal(target, later)
        self.assertEqual((next_state["sessionId"], next_state["next"]), (state["sessionId"], 2))
        receiver = Receiver(self.trust, pair, self.receiver.snapshot())
        self.assertEqual(receiver.open(continued, later), "exhausted pool")

        kem = generate_keypair(XWING_SUITE)
        record = sign_prekey(kem.public_key, "one-time", later, later + 600, self.receive_key.private_seed)
        refill = pair._replace(prekey=record)
        fresh, [replacement] = seal(SessionTarget(refill), later)
        self.assertNotEqual(replacement["sessionId"], state["sessionId"])
        self.assertEqual(replacement["next"], 1)
        self.assertEqual(Receiver(self.trust, refill, kem.private_seed).open(fresh, later), "exhausted pool")

        cutoff = _NOW + _MAX_AGE
        self._publish(3, cutoff - 1, [], cutoff + 3600)
        seal(target._replace(state=next_state), cutoff - 1)
        with self.assertRaisesRegex(ValueError, "expiry"):
            seal(target._replace(state=next_state), cutoff)

    def test_future_skew_expiry_and_duplicate_message_id(self):
        self.sender.seal("start", _NOW, _NOW + 500)
        init = self.sender.seal("future", _NOW + 301, _NOW + 500)
        outer = json.loads(init)
        signature = bytearray(_raw(outer["s"]))
        signature[0] ^= 1
        forged = json.dumps({**outer, "s": _b64(signature)})
        with self.assertRaisesRegex(EnvelopeError, "signature"):
            self.receiver.open(forged, _NOW)

        header = json.loads(_raw(outer["h"]))
        header["recipients"][0]["session_id"] = _b64(bytes(32))
        mismatched = self._resign(outer, json.dumps(header).encode(), _raw(outer["c"]))
        with self.assertRaisesRegex(EnvelopeError, "transcript"):
            self.receiver.open(mismatched, _NOW)
        with self.assertRaisesRegex(FutureEnvelopeError, "timestamp"):
            self.receiver.open(init, _NOW)
        self.assertIsNone(self.receiver.snapshot())
        with self.assertRaisesRegex(EnvelopeError, "expiry"):
            self.receiver.open(init, _NOW + 500)
        self.assertEqual(self.receiver.open(init, _NOW + 1), "future")
        with self.assertRaisesRegex(EnvelopeError, "Replay"):
            self.receiver.open(init, _NOW)
        msg_id = _raw(json.loads(_raw(json.loads(init)["h"]))["msg_id"])

        def reuse_id(size):
            return msg_id if size == 16 else token_bytes(size)

        with patch("darkband.pairwise.token_bytes", side_effect=reuse_id):
            replay = self.sender.seal("reused ID", _NOW + 301, _NOW + 500)
        with self.assertRaisesRegex(EnvelopeError, "Replay"):
            self.receiver.open(replay, _NOW + 1)

    def test_signed_low_order_kem_ciphertext_is_a_permanent_rejection(self):
        wire = self.sender.seal("valid", _NOW, _NOW + 500)
        outer = json.loads(wire)
        header = json.loads(_raw(outer["h"]))
        entry = header["recipients"][0]
        kem_ciphertext = _raw(entry["kem_ct"])[:-32] + bytes(32)
        opening = _Opening(entry["opened_at"], _raw(entry["prekey_id"]), kem_ciphertext)
        entry["kem_ct"] = _b64(kem_ciphertext)
        entry["session_id"] = _b64(_session_id(
            self.pair, opening, _raw(entry["sender_cert_hash"]), _raw(entry["recipient_cert_hash"]),
        ))
        malformed = self._resign(outer, json.dumps(header).encode(), _raw(outer["c"]))

        with self.assertRaisesRegex(EnvelopeError, "^Invalid KEM ciphertext$"):
            self.receiver.open(malformed, _NOW)
        self.assertEqual(self.receiver.open(wire, _NOW), "valid")

    def test_revocation_list_update_during_processing_does_not_advance_state(self):
        def refresh_on_sign(*args):
            self._publish(2, _NOW, [])
            return sign(*args)

        def refresh_on_verify(*args):
            self._publish(3, _NOW, [])
            return verify(*args)

        with patch("darkband.pairwise.sign", side_effect=refresh_on_sign):
            with self.assertRaisesRegex(ValueError, "list changed"):
                self.sender.seal("try", _NOW, _NOW + 500)
        wire = self.sender.seal("retry", _NOW, _NOW + 500)
        self.assertEqual(json.loads(_raw(json.loads(wire)["h"]))["recipients"][0]["n"], 0)
        with patch("darkband.pairwise.verify", side_effect=refresh_on_verify):
            with self.assertRaisesRegex(ValueError, "list changed"):
                self.receiver.open(wire, _NOW)
        self.assertEqual(self.receiver.open(wire, _NOW), "retry")

    def test_authenticated_malformed_payload_consumes_keys_under_unchanged_trust(self):
        exp = _NOW + 500
        valid = self.sender.seal("untouched skipped key", _NOW, exp)

        def corrupt_padding(body):
            return _encode_body(body)[:-1] + b"\x01"

        with patch("darkband.pairwise._encode_body", side_effect=corrupt_padding):
            delayed = self.sender.seal("delayed malformed payload", _NOW, exp)
            opening = self.sender.seal("malformed payload opens session", _NOW, exp)

        with ThreadPoolExecutor(1) as updates:
            def refresh_trust(key):
                decrypt = AESGCM(key).decrypt

                def decrypt_and_refresh(*args):
                    plaintext = decrypt(*args)
                    if len(plaintext) >= 1024:
                        updates.submit(self._publish, 2, _NOW, []).result()
                    return plaintext

                return SimpleNamespace(decrypt=decrypt_and_refresh)

            with patch("darkband.pairwise.AESGCM", side_effect=refresh_trust):
                with self.assertRaisesRegex(ValueError, "list changed"):
                    self.receiver.open(opening, _NOW)

            def decode_and_refresh(plaintext):
                updates.submit(self._publish, 3, _NOW, []).result()
                return _decode_body(plaintext)

            with patch("darkband.pairwise._decode_body", side_effect=decode_and_refresh):
                with self.assertRaisesRegex(ValueError, "list changed"):
                    self.receiver.open(opening, _NOW)
        self.assertIsNone(self.receiver._session)
        self.assertEqual(self.receiver._prekey_seed, self.kem.private_seed)

        for malformed in (opening, delayed):
            with self.assertRaisesRegex(ValueError, "payload length or padding"):
                self.receiver.open(malformed, _NOW)
            with self.assertRaisesRegex(ValueError, "Replayed envelope"):
                self.receiver.open(malformed, _NOW)
        self.assertIsNone(self.receiver._prekey_seed)
        self.assertNotIn(1, self.receiver._skipped)
        self.assertEqual(self.receiver.open(valid, _NOW), "untouched skipped key")
        self.assertEqual(self.receiver.open(self.sender.seal("next", _NOW, exp), _NOW), "next")

    def test_authenticated_invalid_payload_structures_are_rejected_and_consumed(self):
        for payload, reason in (
            (b'{"type":"application/a2a+json","body":{},"attachments":[]}', "Unsupported payload type"),
            (b'{"type":"text/plain","body":42,"attachments":[]}', "Invalid text payload"),
            (b'{"type":"text/plain","body":"text","attachments":[{}]}', "Invalid payload attachments"),
            (b'{"type":"application/json","body":{},"attachments":[],"extra":true}', "Invalid JSON fields"),
            (b'{"type":"application/json","body":{},"attachments":[]} {}', "Extra data"),
        ):
            with self.subTest(payload=payload):
                self._assert_invalid_encrypted_payload(payload, reason)

        for body, reason in (
            (b'{"x":{"a":0,"\\u0061":1}}', "Duplicate JSON field"),
            (b'{"\\ud800":0}', "surrogates not allowed"),
            (b'"\\udfff"', "surrogates not allowed"),
            (b'"\xff"', "invalid start byte"),
            (b'NaN', "nonfinite"),
            (b'1e400', "nonfinite"),
            (b'9007199254740992', "safe range"),
            (b'-9007199254740992e0', "safe integer range"),
            (b'1.5e20', "safe integer range"),
            (b'[' * 65 + b'null' + b']' * 65, "depth limit"),
        ):
            with self.subTest(body=body):
                self._assert_invalid_encrypted_payload(
                    b'{"type":"application/json","body":' + body + b',"attachments":[]}', reason,
                )
        for attachments, reason in (
            (b'null', "Invalid payload attachments"),
            (b'[{"name":"private/file","data":"secret contents"}]', "^Invalid payload attachments$"),
            (b'[{"name":"file","data":"_x"}]', "^Invalid payload attachments$"),
            (b'[{"name":"file","data":"","data":"AA"}]', "^Duplicate JSON field$"),
            (b'[{"name":"\\ud800","data":""}]', "^Invalid payload attachments$"),
            (b'[{"name":"file","data":""},{"name":"file","data":"AA"}]', "^Invalid payload attachments$"),
        ):
            with self.subTest(attachments=attachments):
                self._assert_invalid_encrypted_payload(
                    b'{"type":"text/plain","body":"","attachments":' + attachments + b'}', reason,
                )
        self._assert_invalid_encrypted_payload(
            b'{"type":"text/plain","body":"","attachments":[' + b'0,' * 12000 + b'0]}',
            "^Invalid payload attachments$",
        )
        self.assertEqual(self.receiver.open(self.sender.seal("next", _NOW, _NOW + 500), _NOW), "next")

    def _assert_invalid_encrypted_payload(self, payload, reason):
        plaintext = len(payload).to_bytes(4, "big") + payload
        plaintext += bytes(-len(plaintext) % 1024)
        with patch("darkband.pairwise._encode_body", return_value=plaintext):
            wire = self.sender.seal("text", _NOW, _NOW + 500)
        with self.assertRaisesRegex(PayloadError, reason):
            self.receiver.open_payload(wire, _NOW)
        with self.assertRaisesRegex(EnvelopeError, "Replayed envelope"):
            self.receiver.open_payload(wire, _NOW)

    def test_concurrent_operations_keep_unique_indices_and_allow_one_open(self):
        with ThreadPoolExecutor(2) as threads:
            writes = [threads.submit(self.sender.seal, str(i), _NOW, _NOW + 500) for i in range(2)]
            wires = [write.result() for write in writes]
            indices = [json.loads(_raw(json.loads(wire)["h"]))["recipients"][0]["n"] for wire in wires]
            self.assertEqual(set(indices), {0, 1})
            reads = [threads.submit(self.receiver.open, wires[0], _NOW) for _ in range(2)]
            self.assertEqual([read.result() for read in reads if read.exception() is None], ["0"])
            self.assertEqual(sum(isinstance(read.exception(), ValueError) for read in reads), 1)
        self.assertEqual(self.receiver.open(wires[1], _NOW), "1")

    def test_session_stops_at_1000_messages(self):
        first = self.sender.seal("first", _NOW, _NOW + 500)
        for i in range(1, 1000):
            last = self.sender.seal(str(i), _NOW, _NOW + 500)
        with self.assertRaisesRegex(ValueError, "message index"):
            self.sender.seal("overflow", _NOW, _NOW + 500)
        self.assertEqual(self.receiver.open(last, _NOW), "999")
        saved = json.loads(json.dumps(self.receiver.snapshot()))
        self.assertEqual(saved["next"], 1000)
        self.assertIsNone(saved["chainKey"])
        self.assertEqual(len(saved["skipped"]), 999)
        receiver = Receiver(self.trust, self.pair, saved)
        self.assertEqual(receiver.open(first, _NOW), "first")
        self.assertIsNone(receiver.snapshot()["chainKey"])
        self.assertEqual(len(receiver.snapshot()["skipped"]), 998)
        with self.assertRaisesRegex(ValueError, "Replay"):
            receiver.open(last, _NOW)
