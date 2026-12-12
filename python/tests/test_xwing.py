import json
import unittest
from pathlib import Path

from darkband.xwing import decapsulate, encapsulate, generate_keypair


class XWingTest(unittest.TestCase):
    def test_revision_11_vectors(self):
        path = Path(__file__).resolve().parents[2] / "test-vectors" / "xwing-kem-11.json"
        vectors = json.loads(path.read_text(encoding="utf-8"))["vectors"]
        self.assertEqual(len(vectors), 3)
        for index, vector in enumerate(vectors):
            with self.subTest(vector=index):
                seed, expected_seed, public_key, ciphertext, shared_secret = (
                    bytes.fromhex(vector[field]) for field in ("seed", "sk", "pk", "ct", "ss")
                )
                self.assertEqual(generate_keypair(2, seed=seed), (expected_seed, public_key))
                self.assertEqual(decapsulate(2, ciphertext, expected_seed), shared_secret)

    def test_randomized_round_trip(self):
        private_seed, public_key = generate_keypair(2)
        self.assertEqual((len(private_seed), len(public_key)), (32, 1216))
        self.assertNotEqual(private_seed, generate_keypair(2)[0])

        first_secret, first_ciphertext = encapsulate(2, public_key)
        second_secret, second_ciphertext = encapsulate(2, public_key)
        self.assertEqual((len(first_secret), len(first_ciphertext)), (32, 1120))
        self.assertNotEqual(first_ciphertext, second_ciphertext)
        self.assertEqual(decapsulate(2, first_ciphertext, private_seed), first_secret)
        self.assertEqual(decapsulate(2, second_ciphertext, private_seed), second_secret)

    def test_rejects_other_suites(self):
        private_seed, public_key = generate_keypair(2)
        _, ciphertext = encapsulate(2, public_key)
        for suite in (1, 3, True, 2.0, "2"):
            with self.subTest(suite=suite):
                with self.assertRaisesRegex(ValueError, "suite 2"):
                    generate_keypair(suite)
                with self.assertRaisesRegex(ValueError, "suite 2"):
                    encapsulate(suite, public_key)
                with self.assertRaisesRegex(ValueError, "suite 2"):
                    decapsulate(suite, ciphertext, private_seed)

    def test_rejects_wrong_lengths_and_non_bytes(self):
        private_seed, public_key = generate_keypair(2)
        _, ciphertext = encapsulate(2, public_key)

        for invalid in (
            public_key[:1184],
            public_key[1184:],
            public_key[:-1],
            public_key + b"\0",
            bytearray(public_key),
        ):
            with self.assertRaisesRegex(ValueError, "public key must be 1216 bytes"):
                encapsulate(2, invalid)

        for invalid in (
            ciphertext[:1088],
            ciphertext[1088:],
            ciphertext[:-1],
            ciphertext + b"\0",
            bytearray(ciphertext),
        ):
            with self.assertRaisesRegex(ValueError, "ciphertext must be 1120 bytes"):
                decapsulate(2, invalid, private_seed)

        for invalid in (private_seed[:-1], private_seed + b"\0", bytearray(private_seed)):
            with self.assertRaisesRegex(ValueError, "private seed must be 32 bytes"):
                generate_keypair(2, seed=invalid)
            with self.assertRaisesRegex(ValueError, "private seed must be 32 bytes"):
                decapsulate(2, ciphertext, invalid)

    def test_rejects_invalid_components(self):
        private_seed, public_key = generate_keypair(2)
        _, ciphertext = encapsulate(2, public_key)

        with self.assertRaises(ValueError):
            encapsulate(2, b"\xff\xff\xff" + public_key[3:])
        with self.assertRaises(ValueError):
            encapsulate(2, public_key[:1184] + bytes(32))
        with self.assertRaises(ValueError):
            decapsulate(2, ciphertext[:1088] + bytes(32), private_seed)

    def test_tampered_mlkem_ciphertext_produces_a_different_secret(self):
        private_seed, public_key = generate_keypair(2)
        shared_secret, ciphertext = encapsulate(2, public_key)
        tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        self.assertNotEqual(decapsulate(2, tampered, private_seed), shared_secret)
