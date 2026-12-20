from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from unittest import TestCase

from darkband.identity import Chain, NO_EXPIRY, Trust, VerifiedInstance, sign_admin, sign_instance, sign_revocations, sign_revocation_signer
from darkband.mldsa import MLDSA_SIGNATURE_SIZE, generate_signing_keypair, sign

START = 1_700_000_000
NOW = START + 1000
DAY = 86400


def identifier(value):
    return bytes([value]) * 16


def keypair(value):
    return generate_signing_keypair(bytes([value]) * 32)


class IdentityTest(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.master, cls.admin, cls.instance, cls.signer = map(keypair, (1, 2, 3, 4))
        cls.agent_id, cls.instance_id = identifier(24), identifier(25)
        cls.admin_fields = dict(public_key=cls.admin.public_key, serial=identifier(17), valid_from=START, expires_at=START + 100 * DAY)
        cls.instance_fields = dict(
            public_key=cls.instance.public_key, serial=identifier(18), valid_from=START, expires_at=START + 30 * DAY,
            agent_id=cls.agent_id, instance_id=cls.instance_id, kind="agent", co_hosted=True,
        )
        cls.signer_fields = dict(public_key=cls.signer.public_key, serial=identifier(19), valid_from=START, expires_at=START + 90 * DAY)
        cls.snapshot_fields = dict(
            sequence=42, issued_at=NOW, next_update=NOW + 3600,
            denied_instance_ids=[identifier(45), identifier(43)], revoked_serials=[(identifier(99), NOW + 10)],
        )
        admin_cert = sign_admin(cls.master.private_seed, **cls.admin_fields)
        instance_cert = sign_instance(admin_cert, cls.admin.private_seed, **cls.instance_fields)
        cls.chain = Chain(admin_cert, instance_cert)
        cls.signer_cert = sign_revocation_signer(admin_cert, cls.admin.private_seed, **cls.signer_fields)
        cls.list = sign_revocations(cls.signer_cert, cls.signer.private_seed, **cls.snapshot_fields)

    def setUp(self):
        self.trust = Trust(self.master.public_key)

    def make_list(self, **overrides):
        return sign_revocations(self.signer_cert, self.signer.private_seed, **(self.snapshot_fields | overrides))

    def test_persistent_chain_requires_explicit_policy(self):
        admin = sign_admin(self.master.private_seed, **(self.admin_fields | dict(expires_at=NO_EXPIRY)))
        signer = sign_revocation_signer(admin, self.admin.private_seed, **(self.signer_fields | dict(expires_at=NO_EXPIRY)))
        instance = sign_instance(admin, self.admin.private_seed, **(self.instance_fields | dict(expires_at=NO_EXPIRY)))
        fields = self.snapshot_fields | dict(next_update=NO_EXPIRY, event_driven=True)
        record = sign_revocations(signer, self.signer.private_seed, **fields)
        self.assertEqual([admin[0], signer[0], instance[0], record[0]], [2, 2, 2, 3])
        with self.assertRaises(ValueError):
            sign_instance(admin, self.admin.private_seed, **self.instance_fields)
        with self.assertRaises(ValueError):
            Trust(self.master.public_key, event_driven=True).update(admin, signer, record, NOW)
        trust = Trust(self.master.public_key, persistent=True)
        later = NOW + 3650 * DAY
        trust.update(admin, signer, record, later)
        trust.verify(Chain(admin, instance), self.agent_id, self.instance_id, later)
        with self.assertRaises(ValueError):
            trust.update(self.chain.admin, self.signer_cert, self.list, NOW)

    def test_event_policy_is_pinned(self):
        expiry = self.signer_fields["expires_at"]
        record = self.make_list(event_driven=True, next_update=expiry)
        trust = Trust(self.master.public_key, event_driven=True)
        trust.update(self.chain.admin, self.signer_cert, record, NOW + DAY)
        with self.assertRaises(ValueError):
            self.trust.update(self.chain.admin, self.signer_cert, record, NOW)
        with self.assertRaises(ValueError):
            trust.update(self.chain.admin, self.signer_cert, self.list, NOW)
        with self.assertRaises(ValueError):
            self.make_list(event_driven=True, next_update=expiry - 1)
        with self.assertRaises(ValueError):
            trust.update(self.chain.admin, self.signer_cert, record, expiry - 300)

    def test_canonical_signing_bytes_and_pinned_principal(self):
        records = (
            (self.chain.admin, 2068, "c2e5f7bd0abc979f727818fe3c0d0e3ccc1d090b576b60412c555e0e9c9855d9"),
            (self.chain.instance, 2068, "df827dc39e1ddbe02559e4958121e37b00b7ebf1ee93b65014bc186f4c6a4434"),
            (self.signer_cert, 2068, "b63f0e97b46b73b46d32e85eb2ca47f1dcd508e944ad62392774e4d34743a2c8"),
            (self.list, 137, "4f6a88ee624373c2c376ba455c1b5aa91b5736883fd1e0082f49fdeb637c9d70"),
        )
        for record, length, expected in records:
            self.assertEqual(len(record), length + MLDSA_SIGNATURE_SIZE)
            self.assertEqual(sha256(record[:length]).hexdigest(), expected)
        self.assertIsNone(self.trust.sequence)
        with self.assertRaisesRegex(ValueError, "No current revocation list"):
            self.trust.verify(self.chain, self.agent_id, self.instance_id, NOW)
        self.trust.update(self.chain.admin, self.signer_cert, self.list, NOW)
        self.assertEqual(self.trust.sequence, 42)
        self.assertEqual(
            self.trust.verify(self.chain, self.agent_id, self.instance_id, NOW),
            VerifiedInstance(self.instance.public_key, sha256(self.chain.instance).digest(), "agent", True, START, START + 30 * DAY),
        )
        for agent_id, instance_id in ((identifier(0), self.instance_id), (self.agent_id, identifier(0))):
            with self.assertRaisesRegex(ValueError, "expected identity"):
                self.trust.verify(self.chain, agent_id, instance_id, NOW)
        human = sign_instance(self.chain.admin, self.admin.private_seed, **(self.instance_fields | {"kind": "human", "co_hosted": False}))
        self.assertEqual(self.trust.verify(Chain(self.chain.admin, human), self.agent_id, self.instance_id, NOW).kind, "human")

    def test_roles_issuer_org_lifetime_and_signature(self):
        self.trust.update(self.chain.admin, self.signer_cert, self.list, NOW)
        with self.assertRaisesRegex(ValueError, "organization"):
            Trust(keypair(10).public_key).update(self.chain.admin, self.signer_cert, self.list, NOW)
        with self.assertRaisesRegex(ValueError, "role"):
            self.trust.update(self.chain.admin, self.chain.instance, self.list, NOW)
        with self.assertRaisesRegex(ValueError, "role"):
            self.trust.verify(Chain(self.chain.admin, self.signer_cert), self.agent_id, self.instance_id, NOW)
        same_key_other_issuer = sign_admin(self.master.private_seed, **(self.admin_fields | {"serial": identifier(33)}))
        with self.assertRaisesRegex(ValueError, "issuer"):
            self.trust.verify(Chain(same_key_other_issuer, self.chain.instance), self.agent_id, self.instance_id, NOW)
        with self.assertRaisesRegex(ValueError, "does not match issuer"):
            sign_instance(self.chain.admin, self.signer.private_seed, **self.instance_fields)
        with self.assertRaisesRegex(ValueError, "master seed"):
            sign_admin(None, **self.admin_fields)
        with self.assertRaisesRegex(ValueError, "interval"):
            sign_instance(self.chain.admin, self.admin.private_seed, **(self.instance_fields | {"expires_at": START + 30 * DAY + 1}))
        with self.assertRaisesRegex(ValueError, "interval"):
            sign_revocation_signer(self.chain.admin, self.admin.private_seed, **(self.signer_fields | {"expires_at": START + 90 * DAY + 1}))
        short_admin = sign_admin(self.master.private_seed, **(self.admin_fields | {"expires_at": NOW + DAY}))
        with self.assertRaisesRegex(ValueError, "lifetime"):
            sign_instance(short_admin, self.admin.private_seed, **self.instance_fields)
        with self.assertRaisesRegex(ValueError, "lifetime"):
            sign_revocation_signer(short_admin, self.admin.private_seed, **self.signer_fields)
        with self.assertRaisesRegex(ValueError, "validity interval"):
            self.trust.verify(self.chain, self.agent_id, self.instance_id, START + 30 * DAY)
        altered = self.chain.instance[:115] + b"\x00" + self.chain.instance[116:]
        with self.assertRaisesRegex(ValueError, "Invalid identity signature"):
            self.trust.verify(Chain(self.chain.admin, altered), self.agent_id, self.instance_id, NOW)
        with self.assertRaisesRegex(ValueError, "certificate length"):
            self.trust.verify(Chain(self.chain.admin, altered[1:]), self.agent_id, self.instance_id, NOW)

    def test_freshness_encoding_and_purpose(self):
        with self.assertRaisesRegex(ValueError, "not current"):
            self.trust.update(self.chain.admin, self.signer_cert, self.list, NOW - 301)
        self.trust.update(self.chain.admin, self.signer_cert, self.list, NOW - 300)
        self.trust.verify(self.chain, self.agent_id, self.instance_id, NOW + 3299)
        with self.assertRaisesRegex(ValueError, "not current"):
            self.trust.verify(self.chain, self.agent_id, self.instance_id, NOW + 3300)
        with self.assertRaisesRegex(ValueError, "interval"):
            self.make_list(next_update=NOW + DAY + 1)
        with self.assertRaisesRegex(ValueError, "safe integer"):
            self.make_list(sequence=2**53)
        with self.assertRaisesRegex(ValueError, "signer interval"):
            self.make_list(issued_at=self.signer_fields["expires_at"] - 100, next_update=self.signer_fields["expires_at"] + 1)
        body = self.list[:137]
        wrong_context = body + sign("asm/v1/cert", body, self.signer.private_seed)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.trust.update(self.chain.admin, self.signer_cert, wrong_context, NOW)
        repeated_body = body[:97] + body[81:97] + body[113:]
        repeated = repeated_body + sign("asm/v1/revocation", repeated_body, self.signer.private_seed)
        with self.assertRaisesRegex(ValueError, "repeated"):
            self.trust.update(self.chain.admin, self.signer_cert, repeated, NOW)
        with self.assertRaisesRegex(ValueError, "length"):
            self.trust.update(self.chain.admin, self.signer_cert, self.list[:-1], NOW)
        self.trust.verify(self.chain, self.agent_id, self.instance_id, NOW)

    def test_revision_history_survives_signer_rotation(self):
        self.trust.update(self.chain.admin, self.signer_cert, self.list, NOW)
        self.trust.update(self.chain.admin, self.signer_cert, self.list, NOW)
        invalid = (
            ({"sequence": 41}, "rollback"),
            ({"next_update": NOW + 3500}, "conflict"),
            ({"sequence": 43, "denied_instance_ids": []}, "denied instance"),
            ({"sequence": 43, "revoked_serials": [(identifier(99), NOW + 11)]}, "changed a revoked serial"),
        )
        for overrides, message in invalid:
            with self.assertRaisesRegex(ValueError, message):
                self.trust.update(self.chain.admin, self.signer_cert, self.make_list(**overrides), NOW)
        drop_serial = self.make_list(sequence=43, revoked_serials=[])
        with self.assertRaisesRegex(ValueError, "dropped a revoked serial"):
            self.trust.update(self.chain.admin, self.signer_cert, drop_serial, NOW + 309)
        self.trust.update(self.chain.admin, self.signer_cert, self.make_list(sequence=43), NOW + 310)

        new_admin = sign_admin(self.master.private_seed, **(self.admin_fields | {"serial": identifier(20)}))
        new_signer = keypair(9)
        new_signer_cert = sign_revocation_signer(new_admin, self.admin.private_seed, **(self.signer_fields | {
            "serial": identifier(21), "public_key": new_signer.public_key,
        }))
        old_chain_serials = [(fields["serial"], fields["expires_at"]) for fields in (self.admin_fields, self.signer_fields)]
        rotated = sign_revocations(new_signer_cert, new_signer.private_seed, **(self.snapshot_fields | {
            "sequence": 44, "revoked_serials": self.snapshot_fields["revoked_serials"] + old_chain_serials,
        }))
        self.trust.update(new_admin, new_signer_cert, rotated, NOW + 310)
        with self.assertRaisesRegex(ValueError, "Revoked"):
            self.trust.verify(self.chain, self.agent_id, self.instance_id, NOW + 310)
        with self.assertRaisesRegex(ValueError, "Revoked list signer chain"):
            denied_publisher = self.make_list(sequence=45, revoked_serials=old_chain_serials)
            self.trust.update(self.chain.admin, self.signer_cert, denied_publisher, NOW + 310)

    def test_historical_verification_retains_serial_denials_through_lookback_and_skew(self):
        expires_at = START + DAY
        signed_at = expires_at - 1
        serial = identifier(56)
        revoked = Chain(self.chain.admin, sign_instance(
            self.chain.admin, self.admin.private_seed, **(self.instance_fields | {"serial": serial, "expires_at": expires_at}),
        ))

        def snapshot(sequence, issued_at, revoked_serials):
            return self.make_list(sequence=sequence, issued_at=issued_at, next_update=issued_at + 3600,
                                  denied_instance_ids=[], revoked_serials=revoked_serials)

        self.trust.update(self.chain.admin, self.signer_cert, snapshot(42, NOW, [(serial, expires_at)]), NOW)
        old_prune_time = expires_at + 600
        with self.assertRaisesRegex(ValueError, "dropped a revoked serial"):
            self.trust.update(self.chain.admin, self.signer_cert, snapshot(43, old_prune_time, []), old_prune_time)

        last_supported_time = signed_at + 60 * DAY
        retained = snapshot(43, last_supported_time, [(serial, expires_at)])
        for verifier in (self.trust, Trust(self.master.public_key)):
            verifier.update(self.chain.admin, self.signer_cert, retained, last_supported_time)
            with self.assertRaisesRegex(ValueError, "Revoked instance or certificate"):
                verifier.verify_historical(revoked, self.agent_id, self.instance_id, last_supported_time, signed_at)
            verifier.verify_historical(self.chain, self.agent_id, self.instance_id, last_supported_time, signed_at)
            with self.assertRaisesRegex(ValueError, "historical verification window"):
                verifier.verify_historical(self.chain, self.agent_id, self.instance_id, last_supported_time + 1, signed_at)

        prune_time = expires_at + 60 * DAY + 300
        pruned = snapshot(44, prune_time, [])
        with self.assertRaisesRegex(ValueError, "dropped a revoked serial"):
            self.trust.update(self.chain.admin, self.signer_cert, pruned, prune_time - 1)
        for verifier in (self.trust, Trust(self.master.public_key)):
            verifier.update(self.chain.admin, self.signer_cert, pruned, prune_time)
            with self.assertRaisesRegex(ValueError, "historical verification window"):
                verifier.verify_historical(revoked, self.agent_id, self.instance_id, prune_time, signed_at)

    def test_instance_denial_remains_after_serial_changes(self):
        entries = [(self.instance_fields["serial"], self.instance_fields["expires_at"])]
        self.trust.update(self.chain.admin, self.signer_cert, self.make_list(denied_instance_ids=[], revoked_serials=entries), NOW)
        with self.assertRaisesRegex(ValueError, "Revoked"):
            self.trust.verify(self.chain, self.agent_id, self.instance_id, NOW)
        renewal = sign_instance(self.chain.admin, self.admin.private_seed, **(self.instance_fields | {"serial": identifier(56)}))
        renewed = Chain(self.chain.admin, renewal)
        self.trust.verify(renewed, self.agent_id, self.instance_id, NOW)
        self.trust.update(self.chain.admin, self.signer_cert, self.make_list(
            sequence=43, denied_instance_ids=[self.instance_id], revoked_serials=entries,
        ), NOW)
        with self.assertRaisesRegex(ValueError, "Revoked"):
            self.trust.verify(renewed, self.agent_id, self.instance_id, NOW)

    def test_concurrent_updates_cannot_roll_back(self):
        earlier = self.make_list(sequence=43)
        later = self.make_list(sequence=44)
        with ThreadPoolExecutor(max_workers=2) as pool:
            commits = [pool.submit(self.trust.update, self.chain.admin, self.signer_cert, record, NOW) for record in (later, earlier)]
            commits[0].result()
            if commits[1].exception() is not None:
                with self.assertRaisesRegex(ValueError, "rollback"):
                    commits[1].result()
        self.assertEqual(self.trust.sequence, 44)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.trust.update(self.chain.admin, self.signer_cert, earlier, NOW)
