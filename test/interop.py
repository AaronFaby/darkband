import json
import sys

from darkband.xwing import XWING_SUITE, decapsulate, encapsulate, generate_keypair

operation, = sys.argv[1:]
data = json.load(sys.stdin)
match operation:
    case "generate":
        secret_key, public_key = generate_keypair(XWING_SUITE)
        result = {"publicKey": public_key.hex(), "secretKey": secret_key.hex()}
    case "encapsulate":
        shared_secret, ciphertext = encapsulate(XWING_SUITE, bytes.fromhex(data["publicKey"]))
        result = {"ciphertext": ciphertext.hex(), "sharedSecret": shared_secret.hex()}
    case "decapsulate":
        shared_secret = decapsulate(
            XWING_SUITE, bytes.fromhex(data["ciphertext"]), bytes.fromhex(data["secretKey"])
        )
        result = {"sharedSecret": shared_secret.hex()}
    case _:
        raise ValueError("Unknown interoperability test operation")

json.dump(result, sys.stdout)
