"""Chiffrement de bout en bout : fermer et ouvrir un message."""
import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _signed_data(sender, recipient, counter, enc_key, nonce, ciphertext) -> bytes:
    """Assemble les champs a signer, chacun precede de sa longueur."""
    fields = [sender.encode(), recipient.encode(), str(counter).encode(), enc_key, nonce, ciphertext]
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def encrypt_message(text, sender, recipient, counter, recipient_rsa_pem, my_sig_key) -> str:
    """Retourne le payload a envoyer au serveur."""
    aes_key = AESGCM.generate_key(bit_length=256)  # nouvelle cle pour chaque message
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, text.encode(), None)
    public_key = serialization.load_pem_public_key(recipient_rsa_pem.encode())
    enc_key = public_key.encrypt(aes_key, OAEP)
    signature = my_sig_key.sign(_signed_data(sender, recipient, counter, enc_key, nonce, ciphertext))
    parts = {"enc_key": enc_key, "nonce": nonce, "ciphertext": ciphertext, "signature": signature}
    message = {name: base64.b64encode(value).decode() for name, value in parts.items()}
    return base64.b64encode(json.dumps(message).encode()).decode()


def decrypt_message(payload, sender, recipient, counter, my_rsa_key, sender_sig_pem) -> str:
    """Verifie la signature puis dechiffre. Leve une erreur si quelque chose a change."""
    message = json.loads(base64.b64decode(payload))
    enc_key, nonce, ciphertext, signature = (
        base64.b64decode(message[name]) for name in ("enc_key", "nonce", "ciphertext", "signature")
    )
    sig_key = serialization.load_pem_public_key(sender_sig_pem.encode())
    sig_key.verify(signature, _signed_data(sender, recipient, counter, enc_key, nonce, ciphertext))
    aes_key = my_rsa_key.decrypt(enc_key, OAEP)
    return AESGCM(aes_key).decrypt(nonce, ciphertext, None).decode()