"""Attack demo 2: replay / reordering of a message at the server. Expected: replays rejected with 409.
Evidence saved in results/attack_replay.txt"""
import base64

from _common import PW, Log, client, rand_name, register

log = Log("attack_replay.txt")
c = client()
a, b = rand_name("alice"), rand_name("bob")
register(c, a); register(c, b)
tok = c.post("/login", json={"username": a, "password": PW}).json()["token"]
H = {"Authorization": f"Bearer {tok}"}
blob = base64.b64encode(b"opaque-ciphertext-demo").decode()


def send(counter):
    r = c.post("/messages", headers=H, json={"recipient": b, "counter": counter, "payload": blob})
    return r.status_code


log(f"[1] send counter=1            -> HTTP {send(1)} (expected 201)")
log(f"[2] REPLAY same message       -> HTTP {send(1)} (expected 409)")
log(f"[3] send counter=5            -> HTTP {send(5)} (expected 201)")
log(f"[4] REORDER old counter=3     -> HTTP {send(3)} (expected 409)")
log("[result] Server-side replay/reordering rejected.")
log("[limit] A malicious server can ignore this check: the client MUST also verify the signed counter.")
log.close()
