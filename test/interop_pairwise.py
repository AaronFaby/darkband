from secrets import token_bytes

from darkband.identity import (
    Chain, Trust, sign_admin, sign_instance, sign_revocation_signer, sign_revocations,
)
from darkband.mldsa import generate_signing_keypair
from darkband.pairwise import Pair, Peer, Receiver, Sender, seal_room

NOW = 1


def _restore(context):
    raw = bytes.fromhex
    admin = raw(context["admin"])
    trust = Trust(raw(context["masterPublicKey"]))
    trust.update(admin, raw(context["listSigner"]), raw(context["list"]), NOW)

    def peer(fields):
        return Peer(
            raw(fields["agentId"]), raw(fields["instanceId"]),
            Chain(admin, raw(fields["certificate"])),
        )

    pair = Pair(
        raw(context["room"]), 1, peer(context["sender"]), peer(context["recipient"]),
        raw(context["prekey"]), True,
    )
    return trust, pair


def seal_pairwise(recipient, messages):
    master = generate_signing_keypair()
    admin = generate_signing_keypair()
    revoker = generate_signing_keypair()
    sender = generate_signing_keypair()

    def fields(public_key):
        return dict(public_key=public_key, serial=token_bytes(16), valid_from=0, expires_at=10000)

    admin_cert = sign_admin(master.private_seed, **fields(admin.public_key))
    list_signer = sign_revocation_signer(admin_cert, admin.private_seed, **fields(revoker.public_key))
    revocations = sign_revocations(
        list_signer, revoker.private_seed, sequence=1, issued_at=0, next_update=5000,
        denied_instance_ids=[], revoked_serials=[],
    )

    def enroll(public_key):
        agent_id, instance_id = token_bytes(16), token_bytes(16)
        certificate = sign_instance(
            admin_cert, admin.private_seed, **fields(public_key),
            agent_id=agent_id, instance_id=instance_id, kind="agent", co_hosted=False,
        )
        return {
            "agentId": agent_id.hex(), "instanceId": instance_id.hex(),
            "certificate": certificate.hex(),
        }

    context = {
        "masterPublicKey": master.public_key.hex(), "admin": admin_cert.hex(),
        "listSigner": list_signer.hex(), "list": revocations.hex(),
        "room": token_bytes(32).hex(), "sender": enroll(sender.public_key),
        "recipient": enroll(bytes.fromhex(recipient["signerPublicKey"])),
        "prekey": recipient["record"],
    }
    trust, pair = _restore(context)
    endpoint = Sender(trust, pair, sender.private_seed)
    return {"context": context, "wires": [endpoint.seal(message, NOW, 901) for message in messages]}


def open_pairwise(transfer, seed):
    trust, pair = _restore(transfer["context"])
    receiver = Receiver(trust, pair, bytes.fromhex(seed))
    wires = transfer["wires"]
    messages = [receiver.open(wire, NOW) for wire in reversed(wires)]
    try:
        receiver.open(wires[-1], NOW)
    except ValueError as error:
        if "replay" not in str(error).lower():
            raise
    else:
        raise AssertionError("Pairwise receiver accepted a replay")
    return {"messages": messages}


def seal_room_transfer(data):
    restored = [_restore(context) for context in data["contexts"]]
    wire = seal_room(
        restored[0][0], [pair for _, pair in restored], bytes.fromhex(data["signingSeed"]),
        data["message"], NOW, 901, bytes.fromhex(data["messageId"]),
    )
    return {"wire": wire}
