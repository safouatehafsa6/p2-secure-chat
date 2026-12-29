import base64
import json

import pytest
from cryptography.exceptions import InvalidSignature

from src.client.keys import generate_keys, public_pem
from src.common.crypto import decrypt_message, encrypt_message

alice_rsa, alice_sig = generate_keys()
bob_rsa, bob_sig = generate_keys()


def make():
    return encrypt_message("salut Bob", "alice", "bob", 1, public_pem(bob_rsa), alice_sig)


def read(payload, sender="alice", recipient="bob", counter=1):
    return decrypt_message(payload, sender, recipient, counter, bob_rsa, public_pem(alice_sig))


def test_bob_reads_the_message():
    assert read(make()) == "salut Bob"


def test_server_cannot_see_the_text():
    assert b"salut" not in base64.b64decode(make())


@pytest.mark.parametrize("field", ["enc_key", "nonce", "ciphertext", "signature"])
def test_modified_message_is_rejected(field):
    message = json.loads(base64.b64decode(make()))
    data = bytearray(base64.b64decode(message[field]))
    data[0] ^= 1
    message[field] = base64.b64encode(bytes(data)).decode()
    with pytest.raises(InvalidSignature):
        read(base64.b64encode(json.dumps(message).encode()).decode())


@pytest.mark.parametrize("change", [{"sender": "eve"}, {"recipient": "eve"}, {"counter": 2}])
def test_modified_metadata_is_rejected(change):
    with pytest.raises(InvalidSignature):
        read(make(), **change)