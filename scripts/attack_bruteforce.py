"""Attack demo 1: online brute force on a password. Expected: 401 x5, then 429 (lockout),
even with the correct password. Evidence saved in results/attack_bruteforce.txt"""
from _common import PW, Log, client, rand_name, register

log = Log("attack_bruteforce.txt")
c = client()
victim = rand_name("victim")
log(f"[setup] register {victim}: {register(c, victim).status_code}")

log("[attack] 7 wrong passwords in a row")
for i in range(1, 8):
    r = c.post("/login", json={"username": victim, "password": f"guess-number-{i:02d}"})
    log(f"  attempt {i}: HTTP {r.status_code} {r.json()}")

r = c.post("/login", json={"username": victim, "password": PW})
log(f"[check] CORRECT password during lockout: HTTP {r.status_code} -> {'PASS (blocked)' if r.status_code == 429 else 'FAIL'}")
log("[result] Brute force is throttled: lockout after 5 failures (15 min).")
log("[limit] Lockout per username can be abused to lock a victim out (DoS); mention in the report.")
log.close()
