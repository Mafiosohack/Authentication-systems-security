"""
System 6 - regenerate the evidence files in report/.

Each attack runs against a FRESH server process (the apps are in-memory, so a
restart is a clean slate), exactly as each attack's docstring assumes.

  report/.vuln_before_output.txt     8 attacks vs the vulnerable Flask build
  report/.v1_bypass_output.txt       #7, #7b, #1b/#3b vs the FIRST hardening attempt
  report/.hardened_after_output.txt  all 10 attacks vs the hardened build (default mode)
  report/.hardened_onmerits_output.txt  verify_hardened.py (asserts, HARNESS_EXPOSE_TOKENS=1)

The vulnerable #7 runs with OTP_CRACK=0 (Part A only). The full crack takes
tens of minutes; its output is kept in report/.attack7_fullcrack_output.txt.

Run:  python run_evidence.py
"""
import os
import sys
import time
import subprocess
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
BASE = "http://127.0.0.1:5000"
TARGETS = {
    "vulnerable": os.path.join(HERE, "vulnerable", "vulnerable_account_recovery.py"),
    "v1": os.path.join(HERE, "hardened", "v1_first_attempt_account_recovery.py"),
    "hardened": os.path.join(HERE, "hardened", "hardened_account_recovery.py"),
}
ORIGINAL = ["enrollment_enumeration", "mass_assignment", "recovery_enumeration",
            "host_header_injection", "weak_secrets", "token_replay",
            "otp_bruteforce", "idor_reset"]
BYPASS = ["otp_bruteforce", "otp_lockout_reset", "enumeration_side_channels"]


def _port_open():
    try:
        requests.get(BASE + "/outbox", timeout=0.5)
        return True
    except requests.RequestException:
        return False


def start(target):
    if _port_open():
        sys.exit("port 5000 is already in use - stop the other server first")
    p = subprocess.Popen([PY, TARGETS[target]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(80):
        if _port_open():
            return p
        time.sleep(0.25)
    p.kill()
    sys.exit(f"{target} did not start")


def stop(p):
    p.terminate()
    p.wait(timeout=5)
    for _ in range(40):
        if not _port_open():
            return
        time.sleep(0.1)


def run_attack(target, name):
    p = start(target)
    try:
        env = dict(os.environ, OTP_CRACK="0", PYTHONIOENCODING="utf-8")
        out = subprocess.run([PY, os.path.join(HERE, "attacks", f"attack_{name}.py")],
                             capture_output=True, text=True, env=env, timeout=600)
        return out.stdout + out.stderr
    finally:
        stop(p)


def write(fname, title, target, names):
    parts = [f"### {title} ###\n"]
    for n in names:
        print(f"  {target:<10} attack_{n}.py")
        parts.append(f"\n########## {n} ##########\n{run_attack(target, n)}")
    with open(os.path.join(HERE, "report", fname), "w", encoding="utf-8") as fh:
        fh.write("".join(parts))


def main():
    write(".vuln_before_output.txt", "VULNERABLE BUILD (Flask)", "vulnerable", ORIGINAL)
    write(".v1_bypass_output.txt", "FIRST HARDENING ATTEMPT (v1) - bypasses", "v1", BYPASS)
    write(".hardened_after_output.txt", "HARDENED BUILD r2 (default secure mode)", "hardened",
          ORIGINAL + BYPASS[1:])
    print("  verify_hardened.py")
    out = subprocess.run([PY, os.path.join(HERE, "verify_hardened.py")], capture_output=True, text=True)
    with open(os.path.join(HERE, "report", ".hardened_onmerits_output.txt"), "w", encoding="utf-8") as fh:
        fh.write("### HARDENED BUILD r2 - on-merits asserts (HARNESS_EXPOSE_TOKENS=1) ###\n" + out.stdout + out.stderr)
    print("done" if out.returncode == 0 else "verify_hardened.py FAILED")
    sys.exit(out.returncode)


if __name__ == "__main__":
    main()
