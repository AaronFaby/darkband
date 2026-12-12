import json
import unittest
from pathlib import Path

from darkband.xwing import XWING_SUITE, decapsulate, encapsulate, generate_keypair

_VECTOR_PATH = Path(__file__).resolve().parents[2] / "test-vectors" / "xwing-kem-11.json"
_VECTORS = json.loads(_VECTOR_PATH.read_text(encoding="utf-8"))["vectors"]


class XWingTest(unittest.TestCase):
    def test_revision_11_vectors(self):
        self.assertEqual(len(_VECTORS), 3)
        for index, vector in enumerate(_VECTORS):
            with self.subTest(vector=index):
                seed, expected_seed, public_key, ciphertext, shared_secret = (
                    bytes.fromhex(vector[field]) for field in ("seed", "sk", "pk", "ct", "ss")
                )
                keypair = generate_keypair(XWING_SUITE, seed=seed)
                self.assertEqual(keypair.private_seed, expected_seed)
                self.assertEqual(keypair.public_key, public_key)
                self.assertEqual(
                    decapsulate(XWING_SUITE, ciphertext, expected_seed), shared_secret
                )

    def test_randomized_round_trip(self):
        private_seed, public_key = generate_keypair(XWING_SUITE)
        self.assertEqual((len(private_seed), len(public_key)), (32, 1216))
        self.assertNotEqual(private_seed, generate_keypair(XWING_SUITE).private_seed)

        first_secret, first_ciphertext = encapsulate(XWING_SUITE, public_key)
        second = encapsulate(XWING_SUITE, public_key)
        self.assertEqual((len(first_secret), len(first_ciphertext)), (32, 1120))
        self.assertNotEqual(first_ciphertext, second.ciphertext)
        self.assertEqual(decapsulate(XWING_SUITE, first_ciphertext, private_seed), first_secret)
        self.assertEqual(
            decapsulate(XWING_SUITE, second.ciphertext, private_seed), second.shared_secret
        )

    def test_rejects_other_suites(self):
        self.assertEqual(XWING_SUITE, 2)
        private_seed, public_key = generate_keypair(XWING_SUITE)
        _, ciphertext = encapsulate(XWING_SUITE, public_key)
        for suite in (1, 3, True, 2.0, "2"):
            with self.subTest(suite=suite):
                with self.assertRaisesRegex(ValueError, "suite 2"):
                    generate_keypair(suite)
                with self.assertRaisesRegex(ValueError, "suite 2"):
                    encapsulate(suite, public_key)
                with self.assertRaisesRegex(ValueError, "suite 2"):
                    decapsulate(suite, ciphertext, private_seed)

    def test_rejects_wrong_lengths_and_non_bytes(self):
        private_seed, public_key = generate_keypair(XWING_SUITE)
        _, ciphertext = encapsulate(XWING_SUITE, public_key)

        for invalid in (
            public_key[:1184],
            public_key[1184:],
            public_key[:-1],
            public_key + b"\0",
            bytearray(public_key),
        ):
            with self.assertRaisesRegex(ValueError, "public key must be 1216 bytes"):
                encapsulate(XWING_SUITE, invalid)

        for invalid in (
            ciphertext[:1088],
            ciphertext[1088:],
            ciphertext[:-1],
            ciphertext + b"\0",
            bytearray(ciphertext),
        ):
            with self.assertRaisesRegex(ValueError, "ciphertext must be 1120 bytes"):
                decapsulate(XWING_SUITE, invalid, private_seed)

        for invalid in (private_seed[:-1], private_seed + b"\0", bytearray(private_seed)):
            with self.assertRaisesRegex(ValueError, "private seed must be 32 bytes"):
                generate_keypair(XWING_SUITE, seed=invalid)
            with self.assertRaisesRegex(ValueError, "private seed must be 32 bytes"):
                decapsulate(XWING_SUITE, ciphertext, invalid)

    def test_rejects_noncanonical_mlkem_public_key_coefficients(self):
        public_key = bytes.fromhex(_VECTORS[0]["pk"])
        for coefficient in (3329, 4095):
            with self.subTest(coefficient=coefficient):
                # Replace the first 12-bit coefficient and preserve its neighbor.
                prefix = bytes((coefficient & 0xff, (public_key[1] & 0xf0) | (coefficient >> 8)))
                with self.assertRaises(ValueError):
                    encapsulate(XWING_SUITE, prefix + public_key[2:])

    def test_rejects_low_order_x25519_points(self):
        private_seed, public_key, ciphertext = (
            bytes.fromhex(_VECTORS[0][field]) for field in ("sk", "pk", "ct")
        )
        prime = 2**255 - 19
        for point in (
            bytes(32),
            (1).to_bytes(32, "little"),
            (prime - 1).to_bytes(32, "little"),
            bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            prime.to_bytes(32, "little"),
            bytes(31) + b"\x80",
        ):
            with self.subTest(point=point.hex()):
                with self.assertRaises(ValueError):
                    encapsulate(XWING_SUITE, public_key[:1184] + point)
                with self.assertRaises(ValueError):
                    decapsulate(XWING_SUITE, ciphertext[:1088] + point, private_seed)

    def test_tampered_mlkem_ciphertext_implicitly_rejects(self):
        private_seed, ciphertext, shared_secret = (
            bytes.fromhex(_VECTORS[0][field]) for field in ("sk", "ct", "ss")
        )
        tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        first = decapsulate(XWING_SUITE, tampered, private_seed)
        second = decapsulate(XWING_SUITE, tampered, private_seed)
        self.assertEqual((len(first), len(second)), (32, 32))
        self.assertEqual(first, second)
        self.assertNotEqual(first, shared_secret)

    def test_tampered_x25519_ciphertext_produces_a_different_secret(self):
        private_seed, ciphertext, shared_secret = (
            bytes.fromhex(_VECTORS[0][field]) for field in ("sk", "ct", "ss")
        )
        # X25519 masks its input's top bit, which the X-Wing combiner still binds.
        for index, mask in ((1088, 1), (1119, 0x80)):
            with self.subTest(index=index):
                modified_byte = bytes([ciphertext[index] ^ mask])
                tampered = ciphertext[:index] + modified_byte + ciphertext[index + 1:]
                secret = decapsulate(XWING_SUITE, tampered, private_seed)
                self.assertEqual(len(secret), 32)
                self.assertNotEqual(secret, shared_secret)
