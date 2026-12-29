"""Clés du client : génération, stockage chiffré et export de la clé publique."""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_keys():
    """Retourne (clé privée RSA pour le chiffrement, clé privée Ed25519 pour la signature)."""
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    sig_key = Ed25519PrivateKey.generate()
    return rsa_key, sig_key


def save_private_key(key, path, passphrase: str):
    """Écrit la clé privée chiffrée, sans écraser un fichier existant."""
    data = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode()),
    )
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "xb") as f:
        f.write(data)


def load_private_key(path, passphrase: str):
    """Relit la clé privée. ValueError si la phrase secrète est fausse."""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=passphrase.encode())


def public_pem(private_key) -> str:
    """Retourne la clé publique au format PEM attendu par /register."""
    data = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return data.decode()