"""Attack demos 3 to 6: the script plays a malicious server by editing our own lab database.
The server must be running. Evidence saved in results/attack_e2ee.txt"""
import base64
import contextlib
import getpass
import io
import json
import os
import shutil
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from _common import PW, Log, client, new_keys, rand_name
from src.client import cli

DB = os.environ.get("P2_DB", "chat.db")
SECRET = "rendez-vous a midi"

getpass.getpass = lambda *args: PW   # demo accounts only: same value for password and passphrase
cli.input = lambda *args: "o"        # demo accounts only: fingerprint accepted at first contact


def run(function, *args):
    """Run a real client command and return what it prints."""
    out = io.StringIO()
    with client() as http, contextlib.redirect_stdout(out):
        try:
            function(http, *args)
        except SystemExit as e:
            print(e)
    return out.getvalue().strip()


def sql(query, *args):
    db = sqlite3.connect(DB)
    with db:
        rows = db.execute(query, args).fetchall()
    db.close()
    return rows


def last_message(sender):
    return sql("SELECT id, payload FROM messages WHERE sender=? ORDER BY id DESC LIMIT 1", sender)[0]


def check(label, ok):
    log(f"  -> {'PASS' if ok else 'FAIL'}: {label}")


log = Log("attack_e2ee.txt")
alice, bob = rand_name("alice"), rand_name("bob")
run(cli.register, alice)
run(cli.register, bob)

log("[1] EAVESDROPPING: what the server stores")
run(cli.send, alice, bob, SECRET)
_, payload = last_message(alice)
stored = base64.b64decode(payload)
log(f"  stored: {stored[:100].decode()}...")
check("the plaintext is not visible to the server", SECRET.encode() not in stored)
run(cli.read, bob)

log("[2] TAMPERING: the server changes one bit of the ciphertext")
run(cli.send, alice, bob, SECRET)
message_id, payload = last_message(alice)
message = json.loads(base64.b64decode(payload))
data = bytearray(base64.b64decode(message["ciphertext"]))
data[0] ^= 1
message["ciphertext"] = base64.b64encode(bytes(data)).decode()
sql("UPDATE messages SET payload=? WHERE id=?", base64.b64encode(json.dumps(message).encode()).decode(), message_id)
output = run(cli.read, bob)
log(f"  client: {output}")
check("modified message rejected", "REJETE" in output and SECRET not in output)

log("[3] REPLAY: the server delivers an old message again")
run(cli.send, alice, bob, SECRET)
message_id, _ = last_message(alice)
log(f"  first delivery: {run(cli.read, bob)}")
sql("UPDATE messages SET delivered=0 WHERE id=?", message_id)
output = run(cli.read, bob)
log(f"  second delivery: {output}")
check("replayed message rejected", "rejeu" in output)

log("[4] KEY SUBSTITUTION: the server replaces Bob's public keys")
enc, sig = new_keys()
sql("UPDATE users SET enc_public_key=?, sig_public_key=? WHERE username=?", enc, sig, bob)
output = run(cli.send, alice, bob, SECRET)
log(f"  client: {output}")
check("substitution detected, message not sent", "ALERTE" in output)

log("[limit] Detection relies on the fingerprint checked out-of-band at first contact.")
log.close()
for name in (alice, bob):
    shutil.rmtree(os.path.join("keys", name), ignore_errors=True)
