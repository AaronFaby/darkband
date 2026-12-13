import json
import sys

from darkband.mldsa import generate_signing_keypair
from darkband.pairwise import make_control, verify_control
from darkband.prekey import encapsulate_prekey, sign_prekey
from darkband.xwing import XWING_SUITE, decapsulate, encapsulate, generate_keypair

from interop_pairwise import acknowledge_pairwise, open_pairwise, seal_pairwise, seal_room_transfer

operation, = sys.argv[1:]
data = json.load(sys.stdin)
match operation:
    case "generate":
        secret_key, public_key = generate_keypair(XWING_SUITE)
        result = {"publicKey": public_key.hex(), "secretKey": secret_key.hex()}
    case "generateSigned":
        secret_key, public_key = generate_keypair(XWING_SUITE)
        signing_seed, signer_public_key = generate_signing_keypair()
        record = sign_prekey(public_key, data.get("kind", "one-time"), 0, 2, signing_seed)
        result = {
            "record": record.hex(),
            "signerPublicKey": signer_public_key.hex(),
            "secretKey": secret_key.hex(),
        }
    case "encapsulate":
        shared_secret, ciphertext = encapsulate(XWING_SUITE, bytes.fromhex(data["publicKey"]))
        result = {"ciphertext": ciphertext.hex(), "sharedSecret": shared_secret.hex()}
    case "encapsulateSigned":
        record = bytes.fromhex(data["record"])
        signer_public_key = bytes.fromhex(data["signerPublicKey"])
        forged = record[:-1] + bytes([record[-1] ^ 1])
        wrong_signer = generate_signing_keypair().public_key
        for invalid_record, invalid_signer in ((forged, signer_public_key), (record, wrong_signer)):
            try:
                encapsulate_prekey(invalid_record, invalid_signer, 1)
            except ValueError:
                continue
            raise AssertionError("Signed prekey encapsulation accepted an invalid signature")
        shared_secret, ciphertext = encapsulate_prekey(record, signer_public_key, 1)
        result = {"ciphertext": ciphertext.hex(), "sharedSecret": shared_secret.hex()}
    case "decapsulate":
        shared_secret = decapsulate(
            XWING_SUITE, bytes.fromhex(data["ciphertext"]), bytes.fromhex(data["secretKey"])
        )
        result = {"sharedSecret": shared_secret.hex()}
    case "pairwiseSeal":
        result = seal_pairwise(data, data["messages"])
    case "pairwiseOpen":
        result = open_pairwise(data, data.get("secretKey"))
    case "pairwiseAck":
        result = acknowledge_pairwise(data)
    case "makeSessionControl":
        result = make_control(data["kind"], data["body"], bytes.fromhex(data["signingSeed"]))
    case "verifySessionControls":
        result = [
            verify_control(kind, statement, bytes.fromhex(public_key), now)
            for kind, statement, public_key, now in data
        ]
    case "roomSeal":
        result = seal_room_transfer(data)
    case _:
        raise ValueError("Unknown interoperability test operation")

json.dump(result, sys.stdout)
