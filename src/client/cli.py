"""Client en ligne de commande : register, me, send, read."""
import getpass
import hashlib
import json
import os
import re
import ssl
import sys

import httpx

from src.client.keys import generate_keys, load_private_key, public_pem, save_private_key
from src.common.crypto import decrypt_message, encrypt_message

URL = os.environ.get("P2_URL", "https://localhost:8443")
CERT = os.environ.get("P2_CERT", "certs/cert.pem")


def path(user, name):
    return os.path.join("keys", user, name)


def fingerprint(enc_pem, sig_pem):
    h = hashlib.sha256((enc_pem + sig_pem).encode()).hexdigest()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def load_state(user):
    try:
        with open(path(user, "state.json")) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"sent": {}, "received": {}, "contacts": {}}


def save_state(user, state):
    with open(path(user, "state.json"), "w") as f:
        json.dump(state, f, indent=2)


def register(http, user):
    password = getpass.getpass("Mot de passe du compte (10 caracteres min.) : ")
    passphrase = getpass.getpass("Phrase secrete pour proteger vos cles : ")
    if not passphrase:
        sys.exit("La phrase secrete est obligatoire.")
    rsa_key, sig_key = generate_keys()
    save_private_key(rsa_key, path(user, "rsa.pem"), passphrase)
    save_private_key(sig_key, path(user, "sig.pem"), passphrase)
    r = http.post("/register", json={"username": user, "password": password,
                                     "enc_public_key": public_pem(rsa_key),
                                     "sig_public_key": public_pem(sig_key)})
    if r.status_code != 201:
        os.remove(path(user, "rsa.pem"))
        os.remove(path(user, "sig.pem"))
        sys.exit(f"Inscription refusee : {r.status_code} {r.text}")
    print("Compte cree. Votre empreinte :", fingerprint(public_pem(rsa_key), public_pem(sig_key)))


def login(http, user):
    password = getpass.getpass("Mot de passe du compte : ")
    r = http.post("/login", json={"username": user, "password": password})
    if r.status_code != 200:
        sys.exit(f"Connexion refusee : {r.status_code} {r.text}")
    http.headers["Authorization"] = "Bearer " + r.json()["token"]


def unlock(user):
    passphrase = getpass.getpass("Phrase secrete de vos cles : ")
    try:
        return (load_private_key(path(user, "rsa.pem"), passphrase),
                load_private_key(path(user, "sig.pem"), passphrase))
    except ValueError:
        sys.exit("Phrase secrete incorrecte.")


def contact_keys(http, state, name):
    """Recupere les cles d'un contact et verifie que son empreinte n'a pas change."""
    r = http.get(f"/users/{name}/keys")
    if r.status_code != 200:
        raise ValueError(f"utilisateur inconnu : {name}")
    keys = r.json()
    current = fingerprint(keys["enc_public_key"], keys["sig_public_key"])
    known = state["contacts"].get(name)
    if known is None:
        print(f"Empreinte de {name} : {current}")
        if input("Comparez-la avec cette personne. Identique ? (o/n) ") != "o":
            raise ValueError("empreinte non confirmee")
        state["contacts"][name] = current
    elif known != current:
        raise ValueError(f"ALERTE : la cle de {name} a change (substitution possible)")
    return keys


def send(http, user, recipient, text):
    login(http, user)
    _, sig_key = unlock(user)
    state = load_state(user)
    try:
        keys = contact_keys(http, state, recipient)
    except ValueError as e:
        sys.exit(str(e))
    counter = state["sent"].get(recipient, 0) + 1
    state["sent"][recipient] = counter
    save_state(user, state)  # enregistre avant l'envoi : un compteur n'est jamais reutilise
    payload = encrypt_message(text, user, recipient, counter, keys["enc_public_key"], sig_key)
    r = http.post("/messages", json={"recipient": recipient, "counter": counter, "payload": payload})
    print("Message envoye." if r.status_code == 201 else f"Refuse : {r.status_code} {r.text}")


def read(http, user):
    login(http, user)
    rsa_key, _ = unlock(user)
    state = load_state(user)
    messages = http.get("/messages").json()
    if not messages:
        print("Aucun nouveau message.")
    for m in messages:
        sender, counter = m["sender"], m["counter"]
        try:
            keys = contact_keys(http, state, sender)
            if counter <= state["received"].get(sender, 0):
                raise ValueError("rejeu ou ancien message")
            text = decrypt_message(m["payload"], sender, user, counter, rsa_key, keys["sig_public_key"])
        except Exception as e:
            print(f"Message de {sender} REJETE : {str(e) or type(e).__name__}")
            continue
        state["received"][sender] = counter
        save_state(user, state)
        print(f"{sender} : {text}")
    save_state(user, state)


def main():
    args = sys.argv[1:]
    sizes = {"register": 2, "me": 2, "send": 4, "read": 2}
    if not args or sizes.get(args[0]) != len(args) or not re.fullmatch(r"[A-Za-z0-9_]{3,32}", args[1]):
        sys.exit('Usage : register NOM | me NOM | send NOM DESTINATAIRE "texte" | read NOM')
    command, user = args[0], args[1]
    if command == "me":
        rsa_key, sig_key = unlock(user)
        print("Votre empreinte :", fingerprint(public_pem(rsa_key), public_pem(sig_key)))
        return
    with httpx.Client(base_url=URL, verify=ssl.create_default_context(cafile=CERT), timeout=15) as http:
        if command == "register":
            register(http, user)
        elif command == "send":
            send(http, user, args[2], args[3])
        else:
            read(http, user)


if __name__ == "__main__":
    main()
