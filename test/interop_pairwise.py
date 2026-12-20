from secrets import token_bytes

from darkband.identity import (
    NO_EXPIRY, Chain, Trust, sign_admin, sign_instance, sign_revocation_signer, sign_revocations,
)
from darkband.mldsa import generate_signing_keypair
from darkband.pairwise import Pair, Payload, Peer, Receiver, Sender, SessionTarget, seal_room, seal_sessions

NOW = 1


def _payload(message):
    return Payload(**message) if type(message) is dict else message


def _restore(context, now=NOW):
    raw = bytes.fromhex
    admin = raw(context["admin"])
    trust = Trust(raw(context["masterPublicKey"]), persistent=context.get("persistent", False))
    trust.update(admin, raw(context["listSigner"]), raw(context["list"]), now)

    def peer(fields):
        return Peer(
            raw(fields["agentId"]), raw(fields["instanceId"]),
            Chain(admin, raw(fields["certificate"])),
        )

    pair = Pair(
        raw(context["room"]), context.get("epoch", 1), peer(context["sender"]), peer(context["recipient"]),
        raw(context["prekey"]), context.get("strict", True),
    )
    return trust, pair


def seal_pairwise(recipient, messages):
    persistent = recipient.get("persistent", False)
    master = generate_signing_keypair()
    admin = generate_signing_keypair()
    revoker = generate_signing_keypair()
    sender = generate_signing_keypair()

    def fields(public_key):
        return dict(public_key=public_key, serial=token_bytes(16), valid_from=0, expires_at=NO_EXPIRY if persistent else 10000)

    admin_cert = sign_admin(master.private_seed, **fields(admin.public_key))
    list_signer = sign_revocation_signer(admin_cert, admin.private_seed, **fields(revoker.public_key))
    revocations = sign_revocations(
        list_signer, revoker.private_seed, sequence=1, issued_at=0, next_update=NO_EXPIRY if persistent else 5000,
        denied_instance_ids=[], revoked_serials=[], event_driven=persistent,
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
    trust, pair = _restore({**context, "persistent": persistent})
    endpoint = Sender(trust, pair, sender.private_seed)
    return {"context": context, "wires": [endpoint.seal(_payload(message), NOW, 901) for message in messages]}


def open_pairwise(transfer, seed):
    now = transfer.get("now", NOW)
    trust, pair = _restore(transfer["context"], now)
    receiver = Receiver(trust, pair, transfer["state"] if "state" in transfer else bytes.fromhex(seed))
    wires = transfer["wires"]
    if transfer.get("typed"):
        messages = []
        for wire in reversed(wires):
            payload = receiver.open_payload(wire, now)
            message = payload._asdict()
            if payload.attachments is None:
                del message["attachments"]
            messages.append(message)
    else:
        messages = [receiver.open(wire, now) for wire in reversed(wires)]
    try:
        receiver.open(wires[-1], now)
    except ValueError as error:
        if "replay" not in str(error).lower():
            raise
    else:
        raise AssertionError("Pairwise receiver accepted a replay")
    result = {"messages": messages}
    if transfer.get("persist"):
        result["state"] = receiver.snapshot()
    return result


def acknowledge_pairwise(data):
    trust, pair = _restore(data["context"])
    signing_seed = bytes.fromhex(data["signingSeed"])
    if "ack" in data:
        return Sender(trust, pair, signing_seed, data["state"]).acknowledge(data["ack"], NOW)
    receiver = Receiver(trust, pair, data["state"])
    return receiver.acknowledgment(signing_seed, NOW, 901)


def seal_room_transfer(data):
    now = data.get("now", NOW)
    restored = [_restore(context, now) for context in data["contexts"]]
    if data.get("persist"):
        states = data.get("states", [None] * len(restored))
        acknowledged = data.get("acknowledged", [False] * len(restored))
        targets = [SessionTarget(pair, state, ack) for (_, pair), state, ack in zip(restored, states, acknowledged, strict=True)]
        wire, states = seal_sessions(
            restored[0][0], targets, bytes.fromhex(data["signingSeed"]), _payload(data["message"]),
            now, now + 900, bytes.fromhex(data["messageId"]),
        )
        return {"wire": wire, "states": states}
    wire = seal_room(
        restored[0][0], [pair for _, pair in restored], bytes.fromhex(data["signingSeed"]),
        _payload(data["message"]), now, now + 900, bytes.fromhex(data["messageId"]),
    )
    return {"wire": wire}
