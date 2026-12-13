import json
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from darkband.mldsa import generate_signing_keypair, sign
from darkband.prekey import PrekeyValidityError, encapsulate_prekey, sign_prekey, verify_prekey
from darkband.xwing import XWING_SUITE, decapsulate, generate_keypair

_VECTOR_PATH = Path(__file__).resolve().parents[2] / "test-vectors" / "signed-prekey-v1.json"
_VECTOR = json.loads(_VECTOR_PATH.read_text(encoding="utf-8"))
_SIGNER_SEED = bytes.fromhex(_VECTOR["signerSeed"])
_SIGNER_KEY = bytes.fromhex(_VECTOR["signerPublicKey"])
_PREKEY_PUBLIC = bytes.fromhex(_VECTOR["publicKey"])
_BODY = bytes.fromhex(_VECTOR["body"])
_SIGNATURE = bytes.fromhex(_VECTOR["signature"])
_START, _EXPIRY = _VECTOR["validFrom"], _VECTOR["expiresAt"]


class SignedPrekeyTest(unittest.TestCase):
    def test_fixture_wire_bytes_and_signature(self):
        self.assertEqual(generate_signing_keypair(_SIGNER_SEED).public_key, _SIGNER_KEY)
        fixture = verify_prekey(_BODY + _SIGNATURE, _SIGNER_KEY, _START)
        public_key, key_id, kind, valid_from, expires_at = fixture
        self.assertEqual((public_key, key_id), (_PREKEY_PUBLIC, bytes.fromhex(_VECTOR["keyId"])))
        self.assertEqual((kind, valid_from, expires_at), (_VECTOR["kind"], _START, _EXPIRY))
        self.assertEqual(_BODY[0], _VECTOR["suite"])

        signed = sign_prekey(public_key, kind, valid_from, expires_at, _SIGNER_SEED)
        self.assertEqual(signed[:len(_BODY)], _BODY)
        self.assertEqual(verify_prekey(signed, _SIGNER_KEY, _START), fixture)

    def test_round_trip_to_a_verified_one_time_prekey(self):
        private_seed, public_key = generate_keypair(XWING_SUITE)
        record = sign_prekey(public_key, "one-time", 0, 2**53 - 1, _SIGNER_SEED)
        self.assertEqual(record[:2], b"\x02\x01")
        self.assertEqual(verify_prekey(record, _SIGNER_KEY, 2**53 - 2).kind, "one-time")

        secret, ciphertext = encapsulate_prekey(record, _SIGNER_KEY, 0)
        self.assertEqual(len(secret), 32)
        self.assertEqual(decapsulate(XWING_SUITE, ciphertext, private_seed), secret)

    def test_validity_includes_start_and_excludes_expiry(self):
        record = _BODY + _SIGNATURE
        self.assertEqual(verify_prekey(record, _SIGNER_KEY, _START).valid_from, _START)
        self.assertEqual(verify_prekey(record, _SIGNER_KEY, _EXPIRY - 1).expires_at, _EXPIRY)
        for now in (_START - 1, _EXPIRY):
            with self.subTest(now=now), self.assertRaises(PrekeyValidityError):
                verify_prekey(record, _SIGNER_KEY, now)
        for now in (True, float(_START), 2**53, -1):
            with self.subTest(now=now), self.assertRaises(ValueError):
                verify_prekey(record, _SIGNER_KEY, now)

    def test_signature_and_key_id_are_verified_before_checking_the_window(self):
        wrong_id = _BODY[:18] + bytes([_BODY[18] ^ 1]) + _BODY[19:]
        with self.assertRaisesRegex(ValueError, "Invalid prekey signature"):
            verify_prekey(wrong_id + _SIGNATURE, _SIGNER_KEY, _EXPIRY)
        signature = sign("asm/v1/prekey", wrong_id, _SIGNER_SEED)
        with self.assertRaisesRegex(ValueError, "Prekey ID"):
            verify_prekey(wrong_id + signature, _SIGNER_KEY, _EXPIRY)

    def test_signing_rejects_invalid_fields(self):
        for start, expiry in (
            (True, _EXPIRY), (float(_START), _EXPIRY), (-1, _EXPIRY),
            (_START, 2**53), (_START, _START), (_START, _START - 1),
            (_START, _EXPIRY + 1),
        ):
            with self.subTest(start=start, expiry=expiry), self.assertRaises(ValueError):
                sign_prekey(_PREKEY_PUBLIC, "fallback", start, expiry, _SIGNER_SEED)

        with self.assertRaises(ValueError):
            sign_prekey(_PREKEY_PUBLIC, "unknown", _START, _EXPIRY, _SIGNER_SEED)
        for key in (_PREKEY_PUBLIC[:-1], _PREKEY_PUBLIC + b"\0", bytearray(_PREKEY_PUBLIC)):
            with self.assertRaises(ValueError):
                sign_prekey(key, "fallback", _START, _EXPIRY, _SIGNER_SEED)

    def test_rejects_malformed_bodies_even_with_valid_signatures(self):
        for offset, value in (
            (0, b"\x01"), (1, b"\x03"),
            (2, (2**53).to_bytes(8, "big")),
            (10, _START.to_bytes(8, "big")),
            (10, (_EXPIRY + 1).to_bytes(8, "big")),
            (18, bytes([_BODY[18] ^ 1])),
        ):
            body = _BODY[:offset] + value + _BODY[offset + len(value):]
            signature = sign("asm/v1/prekey", body, _SIGNER_SEED)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                verify_prekey(body + signature, _SIGNER_KEY, _START)

    def test_rejects_substituted_keys_without_encapsulating(self):
        for offset in (0, 1184):
            public_key = bytearray(_PREKEY_PUBLIC)
            public_key[offset] ^= 1
            body = _BODY[:18] + sha256(public_key).digest() + bytes(public_key)
            with self.subTest(offset=offset), patch("darkband.prekey.encapsulate") as kem:
                with self.assertRaisesRegex(ValueError, "Invalid prekey signature"):
                    encapsulate_prekey(body + _SIGNATURE, _SIGNER_KEY, _START)
                kem.assert_not_called()

    def test_rejects_invalid_records_signer_and_signature(self):
        record = _BODY + _SIGNATURE
        other_key = generate_signing_keypair().public_key
        with self.assertRaises(ValueError):
            verify_prekey(record, other_key, _START)
        for invalid in (
            record[:-1], record + b"\0", bytearray(record),
            record[:-1] + bytes([record[-1] ^ 1]),
            _BODY + sign("asm/v1/enroll", _BODY, _SIGNER_SEED),
        ):
            with self.assertRaises(ValueError):
                verify_prekey(invalid, _SIGNER_KEY, _START)
