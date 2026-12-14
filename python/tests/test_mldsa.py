import unittest

from darkband.mldsa import generate_signing_keypair, sign, verify


class MLDSATest(unittest.TestCase):
    def test_randomized_signatures_are_bound_to_context_key_and_message(self):
        private_seed, public_key = generate_signing_keypair()
        self.assertEqual((len(private_seed), len(public_key)), (32, 1952))
        other_key = generate_signing_keypair()
        self.assertNotEqual(private_seed, other_key.private_seed)

        context = "asm/v1/room-invite"
        message = b"invitation"
        first = sign(context, message, private_seed)
        second = sign(context, message, private_seed)
        self.assertEqual((len(first), len(second)), (3309, 3309))
        self.assertNotEqual(first, second)
        self.assertTrue(verify(context, message, first, public_key))
        self.assertTrue(verify(context, message, second, public_key))
        self.assertFalse(verify("asm/v1/enroll", message, first, public_key))
        self.assertFalse(verify(context, message + b"\0", first, public_key))
        self.assertFalse(verify(context, message, first, other_key.public_key))

    def test_directory_refresh_context_is_distinct_from_admin_directory(self):
        private_seed, public_key = generate_signing_keypair()
        message = b"directory refresh binding"
        signature = sign("asm/v1/directory-refresh", message, private_seed)
        self.assertTrue(verify("asm/v1/directory-refresh", message, signature, public_key))
        self.assertFalse(verify("asm/v1/directory", message, signature, public_key))

    def test_rejects_unsupported_contexts_for_sign_and_verify(self):
        keypair = generate_signing_keypair()
        signature = sign("asm/v1/prekey", b"message", keypair.private_seed)
        for context in ("", "asm/v1/unknown", "asm/v1/prekey\0", b"asm/v1/prekey"):
            with self.subTest(context=context):
                with self.assertRaises(ValueError):
                    sign(context, b"message", keypair.private_seed)
                with self.assertRaises(ValueError):
                    verify(context, b"message", signature, keypair.public_key)

    def test_rejects_wrong_input_types_and_sizes(self):
        seed, public_key = generate_signing_keypair()
        context, message = "asm/v1/prekey", b"prekey"
        signature = sign(context, message, seed)
        for malformed_seed in (seed[:-1], seed + b"\0", bytearray(seed)):
            with self.assertRaises(ValueError):
                generate_signing_keypair(malformed_seed)
            with self.assertRaises(ValueError):
                sign(context, message, malformed_seed)

        with self.assertRaises(ValueError):
            sign(context, bytearray(message), seed)
        self.assertFalse(verify(context, bytearray(message), signature, public_key))
        for malformed_signature in (signature[:-1], signature + b"\0", bytearray(signature)):
            self.assertFalse(verify(context, message, malformed_signature, public_key))
        for malformed_key in (public_key[:-1], public_key + b"\0", bytearray(public_key)):
            self.assertFalse(verify(context, message, signature, malformed_key))
