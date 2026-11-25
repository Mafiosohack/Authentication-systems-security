"""
System 6 - Account Recovery & Enrollment
PHASE 3: HARDENED IMPLEMENTATION  (FastAPI)  --  revision 2

A clean rebuild of the recovery + enrollment flow with security designed in,
not patched on. Endpoints and JSON shapes match the vulnerable Flask app so
the Phase 2 attack scripts run against it (same host/port 5000).

Each of the 8 vulnerabilities from the CLAUDE.md map is addressed below, and
every security decision is inline-commented with the WHY and the TRADEOFF.

Revision 2 closes three bypasses a second review found in the first hardening
attempt (kept as hardened/v1_first_attempt_account_recovery.py):
  * R2-A  #7 lockout was per-challenge and reset by every new /forgot-password.
          Now the failure budget is per ADDRESS over 24 h and survives reissue,
          and code issuance itself is limited.
  * R2-B  #1 leaked through timing (Argon2 only on the new-account branch) and
          through the attacker's own inbox (username collision -> "exists"
          notice). Now both branches do identical work, and an account only
          exists after its email is verified.
  * R2-C  /login's missing-account path ran hash()+verify() (2x Argon2), making
          the timing gap bigger. Now it verifies against one precomputed hash.

Run:  python hardened_account_recovery.py     (serves on 127.0.0.1:5000)

Two operating modes (a study-harness convenience, NOT a product feature):
  * default            -> /outbox returns delivery STATUS ONLY (no secrets).
  * HARNESS_EXPOSE_TOKENS=1 -> /outbox also returns the raw token/OTP, so the
                          harness can drive the legitimate happy path and can
                          test the fixes on their merits when we GENEROUSLY
                          assume the attacker already holds a valid token.
  Either way /outbox is harness plumbing that stands in for everybody's
  mailbox at once. It is NOT production-correct: even redacted, the mere
  presence of an entry says "this address got mail". Production has no such
  endpoint; mail goes only to the address on file.
"""

import os
import time
import hmac
import hashlib
import secrets
import unicodedata
from collections import deque, defaultdict
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
import uvicorn

app = FastAPI(title="System 6 - Hardened Account Recovery")

# --- SECURITY DECISION: reset URLs are built from a server-side constant,
#     never from the request. This is the whole fix for VULN #4 (host-header
#     injection): the Host header is attacker-controlled and must never
#     influence a security-relevant absolute URL.
#     TRADEOFF: multi-tenant/multi-domain deployments must configure BASE_URL
#     per environment (env var) instead of "just using whatever host came in".
BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:5000")

# Test-only switch (see module docstring). Off by default.
HARNESS_EXPOSE_TOKENS = os.environ.get("HARNESS_EXPOSE_TOKENS", "0") == "1"

# --- SECURITY DECISION: passwords are hashed with Argon2id (argon2-cffi).
#     The recovery path WRITES new passwords, so weak storage here would undo
#     everything. Argon2 is memory-hard -> resists GPU/ASIC cracking.
#     TRADEOFF: CPU/memory cost per hash (intentional); fine for auth volumes.
ph = PasswordHasher()

# --- SECURITY DECISION (R2-C): one precomputed hash of a random value. A
#     login for a missing account verifies against THIS, so both branches do
#     exactly one Argon2 verify. v1 did ph.hash()+ph.verify() here, which is
#     two Argon2 operations and made the missing-account path ~2x SLOWER.
DUMMY_HASH = ph.hash(secrets.token_urlsafe(16))

# --- Password policy (baseline hygiene, NIST SP 800-63B-4 §3.1.1.2) -------
#     15 characters minimum for a password used as a single factor (which it
#     is here); accept at least 64. The 128 cap bounds Argon2 work per request.
#     No composition rules, per the same section.
#     TRADEOFF: a breached-password blocklist check is also required by NIST
#     and is NOT implemented in this harness (no corpus shipped).
PW_MIN, PW_MAX = 15, 128

# --- Token / OTP lifecycle parameters (VULN #6 / #7) ----------------------
TOKEN_TTL_SECONDS = 15 * 60          # reset link token + OTP lifetime
VERIFY_TTL_SECONDS = 24 * 3600       # email-verification link lifetime

# --- SECURITY DECISION (VULN #7, R2-A): the OTP failure budget belongs to
#     the ADDRESS, not to the challenge, and it is NOT reset when a new code
#     is issued. v1 kept the counter on the challenge, so asking for a fresh
#     code every 4 guesses meant the lockout never fired.
#     Math: 5 wrong guesses per address per 24 h is ~1,825 guesses a year
#     against a 10^6 space, ~0.18 % per account per year, and every live code
#     needs a /forgot-password that mails the victim.
#     Once the budget is spent, ONLY the OTP path is closed. The 256-bit link
#     token in the same email keeps working, so an attacker who burns the
#     budget cannot lock the real user out of recovery (OWASP Forgot Password
#     Cheat Sheet: do not lock accounts in response to recovery abuse).
#     The budget is kept for unknown addresses too, so the 400 -> 429 switch
#     happens at the same count whether or not the account exists.
OTP_MAX_FAILS = 5
OTP_FAIL_WINDOW = 24 * 3600

# --- SECURITY DECISION (R2-A): limit how often recovery mail can be issued
#     per address. Stops mail bombing and caps how many live OTPs exist.
#     Over the limit the response is the SAME generic 200 (no oracle) and
#     nothing new is issued.
RECOVERY_MAX_PER_WINDOW = 5
RECOVERY_WINDOW = 3600

IP_WINDOW_SECONDS = 60               # sliding window for per-IP throttling
IP_MAX_VERIFY = 20                   # max /verify-otp per IP per window
IP_MAX_RESET = 20                    # max /reset-password per IP per window
IP_MAX_FORGOT = 30                   # max /forgot-password per IP per window
IP_MAX_REGISTER = 30                 # max /register + /verify-email per IP


# ==========================================================================
# In-memory data store (a study harness; a real app uses a real DB).
# ==========================================================================
# users: normalized email -> record. Passwords stored ONLY as Argon2 hashes.
USERS: dict[str, dict] = {}

# Pending (unverified) registrations: sha256(verify_token) -> record.
# --- SECURITY DECISION (VULN #1, R2-B): an account does not exist until its
#     email is verified. This closes account PRE-HIJACKING (attacker signs up
#     with the victim's address first) and moves the username-collision check
#     behind proof of email control; see /verify-email.
PENDING: dict[str, dict] = {}

# Active reset tokens: sha256(token) -> {email, created_at}.
# --- SECURITY DECISION (VULN #5): tokens are stored HASHED at rest. A DB
#     leak then exposes no usable tokens (finding a sha256 preimage of a
#     256-bit random value is infeasible).
RESET_TOKENS: dict[str, dict] = {}

# OTP challenges: email -> {otp_hash, created_at}.
# NOTE ON HONESTY: the OTP is also stored as sha256, but that buys almost
# nothing. There are only 10^6 codes, so anyone holding the hash recovers the
# code in well under a second. What protects the OTP is the attempt budget
# and the 15-minute TTL, not the hash.
OTP_CHALLENGES: dict[str, dict] = {}

# Rolling-window counters: (bucket, key) -> deque[timestamps].
HITS: dict[tuple, deque] = defaultdict(deque)

# Delivered "mail" (harness observability). Secrets are REDACTED unless the
# test-only HARNESS_EXPOSE_TOKENS switch is on.
OUTBOX: dict[str, dict] = {}


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _norm_email(raw: str) -> Optional[str]:
    """Canonical form used as the account key, or None if it is not an email.

    --- SECURITY DECISION: one canonical key per mailbox, so VICTIM@corp and
        victim@corp cannot become two accounts. NFKC + lowercase of the whole
        address. TRADEOFF: RFC 5321 lets the local part be case-sensitive; in
        practice almost no provider treats it that way, and a duplicate
        account is the bigger risk.
        Mail is always delivered to the address STORED on the record, never
        to the raw input, so a normalization collision (the 2019 GitHub
        dotless-i class of bug) cannot redirect a reset email.
    """
    e = unicodedata.normalize("NFKC", raw).strip().lower()
    if e.count("@") != 1:
        return None
    local, domain = e.split("@")
    if not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
        return None
    return e


def _norm_username(raw: str) -> str:
    # Uniqueness is checked on a case-folded, NFKC form so "Root" and "root"
    # (or look-alike compatibility characters) count as the same name.
    return unicodedata.normalize("NFKC", raw).strip().casefold()


def _seed():
    """Seed the same victim + admin as the vulnerable build (hashed now)."""
    USERS.clear()
    USERS["victim@corp.example"] = {
        "username": "victim", "email": "victim@corp.example",
        "password_hash": ph.hash("victimPassw0rd!"), "is_admin": False,
    }
    USERS["root@corp.example"] = {
        "username": "root", "email": "root@corp.example",
        "password_hash": ph.hash("s3cr3t-admin"), "is_admin": True,
    }


_seed()


def _over_limit(bucket: str, key: str, limit: int, window: float, record: bool = True) -> bool:
    """Sliding-window counter. True if `key` already has `limit` hits.

    record=True counts this call as a hit when it is allowed.
    --- SECURITY DECISION (VULN #7): caps are enforced per-IP in ADDITION to
        per-address, so one host cannot spray one guess each across many
        accounts. TRADEOFF: shared NAT/proxy egress IPs can throttle innocent
        users; behind a reverse proxy request.client.host is the proxy, so a
        real deployment must take the client IP from a trusted header.
    """
    now = time.time()
    dq = HITS[(bucket, key)]
    while dq and now - dq[0] > window:
        dq.popleft()
    if len(dq) >= limit:
        return True
    if record:
        dq.append(now)
    return False


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _too_many(msg="too many requests, slow down"):
    return JSONResponse({"error": msg}, status_code=429)


def _invalid(msg):
    return JSONResponse({"error": msg}, status_code=400)


# ==========================================================================
# Request models — EXPLICIT ALLOWLISTS (VULN #2)
# ==========================================================================
# --- SECURITY DECISION (VULN #2): every endpoint binds ONLY the fields it
#     declares. `extra="ignore"` means client-supplied keys like "is_admin"
#     are silently dropped instead of flowing into the record. Privilege
#     fields are never client-settable. TRADEOFF: clients that send extra
#     junk get no error; strict mode (extra="forbid", 422) is the alternative.
class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    username: str = Field(min_length=1, max_length=64)
    email: str = Field(max_length=254)
    password: str = Field(min_length=PW_MIN, max_length=PW_MAX)


class VerifyEmailIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    token: str = Field(max_length=128)


class ForgotIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)


class VerifyOtpIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)
    otp: str = Field(max_length=16)


class ResetIn(BaseModel):
    # NOTE: there is DELIBERATELY no "email" field here. Even though the
    # attack sends one, Pydantic drops it (extra="ignore"), so the target
    # account can only ever come from the token record. This is the fix for
    # VULN #8 (broken account binding / IDOR).
    model_config = ConfigDict(extra="ignore")
    token: str = Field(max_length=128)
    new_password: str = Field(min_length=PW_MIN, max_length=PW_MAX)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)
    password: str = Field(max_length=PW_MAX)


# ==========================================================================
# ENROLLMENT
# ==========================================================================
REGISTER_RESPONSE = {"status": "if this is a new account, a verification email has been sent"}


@app.post("/register")
async def register(body: RegisterIn, request: Request):
    if _over_limit("register", _ip(request), IP_MAX_REGISTER, IP_WINDOW_SECONDS):
        return _too_many()
    email = _norm_email(body.email)
    if email is None:
        # Shape validation does not depend on whether the account exists.
        return JSONResponse({"error": "invalid email address"}, status_code=422)

    # --- SECURITY DECISION (VULN #1, R2-B): BOTH branches do the same work.
    #     The Argon2 hash and the token generation run before we branch, so
    #     an existing address no longer answers ~40x faster than a new one
    #     (v1 hashed only on the new branch).
    password_hash = ph.hash(body.password)
    verify_token = secrets.token_urlsafe(32)
    token_hash = _sha256(verify_token)

    if email in USERS:
        # The address already has an account. The OWNER of that mailbox gets
        # a notice; the requester learns nothing from the response.
        _deliver(USERS[email]["email"], kind="exists")
    else:
        # --- SECURITY DECISION (VULN #1, R2-B): no account yet, only a
        #     PENDING record. The username is NOT checked here. v1 checked it
        #     here and mailed an "exists" notice to whatever address came in,
        #     so registering username=root with your own address put the
        #     answer in your own inbox. Now a free and a taken username both
        #     produce the same "verify" mail.
        PENDING[token_hash] = {
            "username": body.username, "email": email,
            "password_hash": password_hash, "created_at": time.time(),
        }
        _deliver(email, kind="verify", token=verify_token,
                 link=f"{BASE_URL}/verify-email?token={verify_token}")

    # One generic response for both branches.
    return REGISTER_RESPONSE


@app.post("/verify-email")
async def verify_email(body: VerifyEmailIn, request: Request):
    if _over_limit("register", _ip(request), IP_MAX_REGISTER, IP_WINDOW_SECONDS):
        return _too_many()
    th = _sha256(body.token)
    rec = PENDING.pop(th, None)
    if not rec or time.time() - rec["created_at"] > VERIFY_TTL_SECONDS:
        return _invalid("invalid or expired verification link")
    if rec["email"] in USERS:
        # Someone else verified this address first.
        return _invalid("invalid or expired verification link")

    # --- SECURITY DECISION (VULN #1, R2-B): this is the ONE place a taken
    #     username is revealed, and only to someone who just proved they
    #     control a real mailbox. That residual is inherent: any system with
    #     unique, self-chosen usernames must tell the chooser "taken" at some
    #     point. Gating it behind email verification makes it slow, per
    #     mailbox and rate-limited instead of a free unauthenticated oracle.
    #     TRADEOFF: the user finds out after clicking the link, not inline.
    wanted = _norm_username(rec["username"])
    if any(_norm_username(u["username"]) == wanted for u in USERS.values()):
        return JSONResponse(
            {"error": "username unavailable; register again with another one"},
            status_code=409)

    USERS[rec["email"]] = {
        "username": rec["username"], "email": rec["email"],
        "password_hash": rec["password_hash"],
        # VULN #2: is_admin is set by the SERVER, never from input.
        "is_admin": False,
    }
    # Other pending sign-ups for the same address are now dead.
    for k, r in list(PENDING.items()):
        if r["email"] == rec["email"]:
            PENDING.pop(k, None)
    return {"status": "email verified, account active"}


# ==========================================================================
# RECOVERY — request
# ==========================================================================
FORGOT_RESPONSE = {"status": "if that email address has an account, a recovery message has been delivered"}


@app.post("/forgot-password")
async def forgot_password(body: ForgotIn, request: Request):
    if _over_limit("forgot-ip", _ip(request), IP_MAX_FORGOT, IP_WINDOW_SECONDS):
        return _too_many()
    email = _norm_email(body.email) or ""
    user = USERS.get(email)

    # --- SECURITY DECISION (VULN #3 + #5): the same work runs for known and
    #     unknown addresses: generate token + OTP with the `secrets` CSPRNG,
    #     hash both, update the per-address issuance counter. Only the final
    #     store-and-mail step differs.
    #     HONEST LIMIT: in production the mail send dominates timing, so the
    #     send itself must go through an async queue for both branches; this
    #     harness has no real mail, so that part cannot be demonstrated here.
    token = secrets.token_urlsafe(32)              # VULN #5: high-entropy, not time-based
    otp = f"{secrets.randbelow(1_000_000):06d}"    # VULN #5: CSPRNG, not random.*
    token_hash, otp_hash = _sha256(token), _sha256(otp)
    now = time.time()
    capped = _over_limit("forgot-addr", email, RECOVERY_MAX_PER_WINDOW, RECOVERY_WINDOW)

    if user is not None and not capped:
        RESET_TOKENS[token_hash] = {"email": email, "created_at": now}
        # A new code replaces the old one, but the failure budget in HITS
        # is untouched (R2-A).
        OTP_CHALLENGES[email] = {"otp_hash": otp_hash, "created_at": now}
        # VULN #4: link built from server BASE_URL, never the Host header.
        reset_link = f"{BASE_URL}/reset-password?token={token}"
        _deliver(user["email"], kind="reset", otp=otp, token=token, link=reset_link)

    # --- SECURITY DECISION (VULN #3): identical response for known/unknown,
    #     and for over-the-limit requests.
    return FORGOT_RESPONSE


# ==========================================================================
# RECOVERY — verify OTP  (rate-limited, budget per address)
# ==========================================================================
@app.post("/verify-otp")
async def verify_otp(body: VerifyOtpIn, request: Request):
    if _over_limit("verify", _ip(request), IP_MAX_VERIFY, IP_WINDOW_SECONDS):
        return _too_many()
    email = _norm_email(body.email) or ""

    # Budget check BEFORE looking at the challenge, and for every address,
    # known or not, so the 429 arrives at the same count either way (R2-A).
    if _over_limit("otp-fail", email, OTP_MAX_FAILS, OTP_FAIL_WINDOW, record=False):
        return _too_many("too many wrong codes; use the reset link in your email instead")

    now = time.time()
    challenge = OTP_CHALLENGES.get(email)
    if challenge and now - challenge["created_at"] > TOKEN_TTL_SECONDS:
        OTP_CHALLENGES.pop(email, None)   # TTL (VULN #6)
        challenge = None

    # --- SECURITY DECISION: constant-time comparison of the OTP hash. With
    #     no challenge we still compare against a random hash so the work is
    #     the same.
    expected = challenge["otp_hash"] if challenge else _sha256(secrets.token_hex(8))
    if hmac.compare_digest(expected, _sha256(body.otp)) and challenge:
        # Success: mint a FRESH short-lived reset token bound to this account.
        # (We cannot return the original link token: only its hash is kept.)
        verified = secrets.token_urlsafe(32)
        RESET_TOKENS[_sha256(verified)] = {"email": email, "created_at": now}
        OTP_CHALLENGES.pop(email, None)   # OTP is single-use (VULN #6)
        return {"status": "otp verified", "token": verified}

    # Wrong (or no live code): spend one unit of the address's budget.
    _over_limit("otp-fail", email, OTP_MAX_FAILS, OTP_FAIL_WINDOW)
    if _over_limit("otp-fail", email, OTP_MAX_FAILS, OTP_FAIL_WINDOW, record=False):
        OTP_CHALLENGES.pop(email, None)   # the live code dies with the budget
        return _too_many("too many wrong codes; use the reset link in your email instead")
    return _invalid("invalid or expired code")


# ==========================================================================
# RECOVERY — reset
# ==========================================================================
@app.post("/reset-password")
async def reset_password(body: ResetIn, request: Request):
    if _over_limit("reset", _ip(request), IP_MAX_RESET, IP_WINDOW_SECONDS):
        return _too_many()

    th = _sha256(body.token)
    record = RESET_TOKENS.get(th)
    if not record:
        # Covers unknown, already-used (deleted), and forged tokens (VULN #5/#6).
        return _invalid("invalid or expired token")

    # TTL enforcement (VULN #6): the created_at we WROTE is now actually CHECKED.
    if time.time() - record["created_at"] > TOKEN_TTL_SECONDS:
        RESET_TOKENS.pop(th, None)
        return _invalid("invalid or expired token")

    # --- SECURITY DECISION (VULN #8): the target account comes ONLY from the
    #     token record. There is no client "email" input in ResetIn, so a
    #     token issued for account A can never reset account B. This is the
    #     core fix — it holds even if the token were guessable.
    target_email = record["email"]
    user = USERS.get(target_email)
    if not user:
        return _invalid("invalid or expired token")

    # Write the new password (Argon2 hash — baseline hygiene).
    user["password_hash"] = ph.hash(body.new_password)

    # --- SECURITY DECISION (VULN #6): single-use + full invalidation. Burn
    #     THIS token and EVERY other outstanding token/challenge for the user,
    #     so a completed reset can never be replayed and older siblings die too.
    #     TRADEOFF: a user with several pending reset emails invalidates them
    #     all on first successful use — the safe choice.
    #     (This system has no sessions; a real one must also revoke them here.)
    for t, rec in list(RESET_TOKENS.items()):
        if rec["email"] == target_email:
            RESET_TOKENS.pop(t, None)
    OTP_CHALLENGES.pop(target_email, None)
    HITS.pop(("otp-fail", target_email), None)   # recovered: budget starts over
    # Tell the owner, so an unexpected reset is noticed (OWASP Forgot Password).
    _deliver(user["email"], kind="password_changed")

    return {"status": "password reset", "account": target_email}


# ==========================================================================
# Support endpoints
# ==========================================================================
@app.post("/login")
async def login(body: LoginIn):
    user = USERS.get(_norm_email(body.email) or "")
    # --- SECURITY DECISION (R2-C): exactly one Argon2 verify on both paths.
    try:
        ph.verify(user["password_hash"] if user else DUMMY_HASH, body.password)
    except (VerificationError, InvalidHashError):
        return JSONResponse({"error": "bad credentials"}, status_code=401)
    if not user:   # unreachable in practice: nobody knows DUMMY_HASH's input
        return JSONResponse({"error": "bad credentials"}, status_code=401)
    return {"status": "ok", "username": user["username"], "is_admin": user["is_admin"]}


def _deliver(email: str, kind: str, otp: Optional[str] = None,
             token: Optional[str] = None, link: Optional[str] = None):
    """Record a delivered 'email'. Secrets are REDACTED unless the test-only
    HARNESS_EXPOSE_TOKENS switch is enabled (see module docstring).

    The record keeps the reset fields (otp/token/reset_link) under the same
    names as the vulnerable build so the attack scripts read it unmodified.
    """
    if HARNESS_EXPOSE_TOKENS:
        entry = {"otp": otp, "token": token, "kind": kind}
    else:
        entry = {"otp": None, "token": None, "kind": kind, "status": "email dispatched"}
    if link is not None:
        entry["reset_link" if kind == "reset" else "link"] = (
            link if HARNESS_EXPOSE_TOKENS else "(delivered privately to the user's mailbox)")
    else:
        entry["reset_link"] = None
    OUTBOX[email] = entry


@app.get("/outbox")
async def outbox():
    return OUTBOX


if __name__ == "__main__":
    # uvicorn ASGI server (FastAPI). Same host/port as the vulnerable app so
    # the Phase 2 attack scripts hit it.
    uvicorn.run(app, host="127.0.0.1", port=5000, log_level="warning")
