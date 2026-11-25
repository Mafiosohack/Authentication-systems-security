"""
System 6 - on-merits verification of the hardened build (revision 2).

Starts a fresh hardened server with HARNESS_EXPOSE_TOKENS=1 (so we can read
tokens from the harness outbox, i.e. we GENEROUSLY assume the attacker holds
real tokens where that is the question) and asserts each defence directly.
Every check is a real assert; a failing defence exits non-zero.

Run:  python verify_hardened.py
"""
import os
import sys
import time
import subprocess
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "http://127.0.0.1:5000"
PW = "a-long-enough-password-1"
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def post(path, body):
    r = requests.post(BASE + path, json=body)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, r.text


def mail(addr):
    return requests.get(BASE + "/outbox").json().get(addr) or {}


def signup(username, email, pw=PW):
    post("/register", {"username": username, "email": email, "password": pw})
    return post("/verify-email", {"token": mail(email).get("token")})


def reset_token(email):
    post("/forgot-password", {"email": email})
    m = mail(email)
    return m.get("token"), m.get("otp")


def start_server():
    env = dict(os.environ, HARNESS_EXPOSE_TOKENS="1")
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "hardened", "hardened_account_recovery.py")],
                         env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            requests.get(BASE + "/outbox", timeout=0.5)
            return p
        except requests.RequestException:
            time.sleep(0.25)
    p.kill()
    sys.exit("hardened server did not start on :5000 (is something else using the port?)")


def main():
    p = start_server()
    try:
        print("\n== Happy path")
        sc, _ = signup("alice", "alice@corp.example")
        check("register + verify-email activates the account", sc == 200)
        check("login works after verification",
              post("/login", {"email": "alice@corp.example", "password": PW})[0] == 200)
        tok, otp = reset_token("alice@corp.example")
        check("reset via link token", post("/reset-password", {"token": tok, "new_password": PW + "x"})[0] == 200)
        _, otp = reset_token("alice@corp.example")
        sc, body = post("/verify-otp", {"email": "alice@corp.example", "otp": otp})
        check("OTP path mints a reset token", sc == 200 and body.get("token"))
        check("reset via OTP-minted token",
              post("/reset-password", {"token": body.get("token"), "new_password": PW + "y"})[0] == 200)

        print("\n== #1 enrollment: pre-hijack, username channel, normalization")
        post("/register", {"username": "squatter", "email": "newhire@corp.example", "password": PW})
        check("unverified sign-up cannot log in (no pre-hijack)",
              post("/login", {"email": "newhire@corp.example", "password": PW})[0] == 401)
        post("/register", {"username": "root", "email": "atk1@attacker.test", "password": PW})
        post("/register", {"username": "freename", "email": "atk2@attacker.test", "password": PW})
        check("taken vs free username: same mail kind in the attacker's inbox",
              mail("atk1@attacker.test").get("kind") == mail("atk2@attacker.test").get("kind") == "verify")
        sc, _ = post("/verify-email", {"token": mail("atk1@attacker.test").get("token")})
        check("taken username surfaces only after proving the mailbox (409)", sc == 409)
        post("/register", {"username": "dup", "email": "VICTIM@Corp.Example", "password": PW})
        check("case variant of an existing address is the SAME account (owner gets 'exists')",
              mail("victim@corp.example").get("kind") == "exists"
              and "VICTIM@Corp.Example" not in requests.get(BASE + "/outbox").json())
        sc, _ = post("/register", {"username": "shorty", "email": "shorty@corp.example", "password": "14-chars-long!"})
        check("14-character password rejected (NIST 800-63B-4 minimum 15)", sc == 422)

        print("\n== #2 mass assignment on merits (account fully verified)")
        post("/register", {"username": "mallory", "email": "mallory@evil.example",
                           "password": PW, "is_admin": 1})
        post("/verify-email", {"token": mail("mallory@evil.example").get("token")})
        sc, body = post("/login", {"email": "mallory@evil.example", "password": PW})
        check("is_admin:1 in the payload is ignored", sc == 200 and body.get("is_admin") is False)

        print("\n== #6 single use + sibling invalidation")
        signup("bob", "bob@corp.example")
        t_old, _ = reset_token("bob@corp.example")
        t_new, _ = reset_token("bob@corp.example")
        check("first use works", post("/reset-password", {"token": t_new, "new_password": PW + "1"})[0] == 200)
        check("replaying the same token fails", post("/reset-password", {"token": t_new, "new_password": PW + "2"})[0] == 400)
        check("older sibling token dies with the reset", post("/reset-password", {"token": t_old, "new_password": PW + "3"})[0] == 400)
        check("owner is notified of the change", mail("bob@corp.example").get("kind") == "password_changed")

        print("\n== #8 binding: attacker's own token cannot touch root")
        tok, _ = reset_token("mallory@evil.example")
        sc, body = post("/reset-password", {"token": tok, "new_password": "i-now-own-root-123", "email": "root@corp.example"})
        check("reset applies to the token's owner", sc == 200 and body.get("account") == "mallory@evil.example")
        check("root unchanged", post("/login", {"email": "root@corp.example", "password": "s3cr3t-admin"})[0] == 200)

        print("\n== #7 OTP budget survives re-issue, and the real user is not locked out")
        signup("carol", "carol@corp.example")
        statuses = []
        for _ in range(3):                       # 3 fresh codes x 2 wrong guesses
            reset_token("carol@corp.example")
            for g in ("000001", "000002"):
                statuses.append(post("/verify-otp", {"email": "carol@corp.example", "otp": g})[0])
        check("only 5 wrong guesses evaluated across 3 fresh codes",
              statuses.count(400) == 4 and statuses[4:] == [429, 429], str(statuses))
        tok, otp = reset_token("carol@corp.example")
        check("even the CORRECT code is refused once the budget is spent",
              post("/verify-otp", {"email": "carol@corp.example", "otp": otp})[0] == 429)
        check("...but the link token still recovers the account (no lockout DoS)",
              post("/reset-password", {"token": tok, "new_password": PW + "c"})[0] == 200)
        unknown = [post("/verify-otp", {"email": "nobody@nowhere.test", "otp": "000001"})[0] for _ in range(6)]
        check("unknown address hits 429 at the same count (no oracle)",
              unknown == [400, 400, 400, 400, 429, 429], str(unknown))

        print("\n== Recovery-mail issuance cap")
        signup("dave", "dave@corp.example")
        toks = [reset_token("dave@corp.example")[0] for _ in range(6)]
        check("6th request inside the hour issues nothing new", toks[5] == toks[4] and len(set(toks[:5])) == 5)
    finally:
        p.terminate()
        p.wait(timeout=5)

    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
