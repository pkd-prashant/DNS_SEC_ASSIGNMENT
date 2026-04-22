#!/usr/bin/env python3
"""
Q5 local Docker/BIND tampering demo.

This is the SEED-lab-style version of Q5:
  1. BIND serves a DNSSEC-signed example.edu zone on localhost:5300.
  2. The script validates www.example.edu A before tampering.
  3. The script edits the signed zone file and changes the A record
     without generating a new RRSIG.
  4. BIND reloads the tampered zone.
  5. The same DNSSEC validation fails at RRSIG verification.

Start BIND first:
    cd q5_tampering_demo
    docker compose up -d

Then run:
    python3 local_tamper_demo.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

try:
    import dns.dnssec
    import dns.flags
    import dns.message
    import dns.name
    import dns.query
    import dns.rdatatype
    import dns.rcode
except ModuleNotFoundError as exc:
    if exc.name == "dns":
        print("[-] Missing Python dependency: dnspython")
        print("    From the repository root, run:")
        print("      python3 -m pip install -r q5_tampering_demo/requirements.txt")
        print("    Or activate your venv first, then run the same pip command.")
        raise SystemExit(1) from exc
    raise


DEMO_DIR = Path(__file__).resolve().parent
ZONE = "example.edu"
TARGET = "www.example.edu"
ORIGINAL_IP = "192.0.2.1"
TAMPERED_IP = "10.0.0.99"
SERVER = "127.0.0.1"
PORT = 5300
SIGNED_ZONE = DEMO_DIR / "zones" / "example.edu.zone.signed"


def query_local(qname: str, rdtype: str):
    request = dns.message.make_query(qname, rdtype, want_dnssec=True)
    request.flags |= dns.flags.RD
    response = dns.query.udp(request, SERVER, port=PORT, timeout=5)
    if response.flags & dns.flags.TC:
        response = dns.query.tcp(request, SERVER, port=PORT, timeout=10)
    return response


def wait_for_bind(max_seconds: int = 60) -> bool:
    print(f"[*] Waiting for BIND on {SERVER}:{PORT} ...")
    for second in range(1, max_seconds + 1):
        try:
            response = query_local(ZONE, "SOA")
            if response.rcode() == dns.rcode.NOERROR:
                print(f"[+] BIND is ready after {second}s")
                return True
        except Exception:
            pass
        time.sleep(1)
    return False


def extract_rrset(response, rdtype):
    for rrset in response.answer:
        if rrset.rdtype == rdtype:
            return rrset
    return None


def extract_covering_rrsig(response, covered_type):
    for rrset in response.answer:
        if rrset.rdtype != dns.rdatatype.RRSIG:
            continue
        for rdata in rrset:
            if rdata.type_covered == covered_type:
                return rrset
    return None


def run_dig(label: str) -> None:
    print(f"\n[dig] {label}")
    if shutil.which("dig") is None:
        print(f"  dig not installed. Equivalent command:")
        print(f"  dig @{SERVER} -p {PORT} {TARGET} A +dnssec +multi")
        return

    result = subprocess.run(
        ["dig", f"@{SERVER}", "-p", str(PORT), TARGET, "A", "+dnssec", "+multi"],
        cwd=DEMO_DIR,
        check=False,
        text=True,
        capture_output=True,
    )
    for line in result.stdout.splitlines():
        keep = (
            ";; flags:" in line
            or "status:" in line
            or "ANSWER SECTION" in line
            or " IN A " in line
            or " RRSIG " in line
        )
        if keep:
            print(f"  {line}")


def validate_local_rrsig(label: str) -> bool:
    print("\n" + "-" * 68)
    print(label)
    print("-" * 68)

    try:
        response = query_local(TARGET, "A")
    except Exception as exc:
        print(f"[-] Query failed: {exc}")
        return False

    print(f"Resolver RCODE        : {dns.rcode.to_text(response.rcode())}")
    print(f"Resolver flags        : {dns.flags.to_text(response.flags)}")
    print(f"Authenticated Data ad : {'SET' if response.flags & dns.flags.AD else 'NOT SET'}")

    answer_rrset = extract_rrset(response, dns.rdatatype.A)
    rrsig_rrset = extract_covering_rrsig(response, dns.rdatatype.A)
    if answer_rrset is None or rrsig_rrset is None:
        print("[-] Missing A RRset or covering RRSIG")
        return False

    for rdata in answer_rrset:
        print(f"A record              : {TARGET} -> {rdata}")
    for sig in rrsig_rrset:
        if sig.type_covered == dns.rdatatype.A:
            print(f"RRSIG                 : covers=A key_tag={sig.key_tag}")

    try:
        dnskey_response = query_local(ZONE, "DNSKEY")
    except Exception as exc:
        print(f"[-] DNSKEY query failed: {exc}")
        return False

    dnskey_rrset = extract_rrset(dnskey_response, dns.rdatatype.DNSKEY)
    if dnskey_rrset is None:
        print("[-] Missing DNSKEY RRset")
        return False

    for key in dnskey_rrset:
        role = "KSK" if key.flags == 257 else "ZSK"
        print(f"DNSKEY                : [{role}] key_tag={dns.dnssec.key_id(key)}")

    keys = {dns.name.from_text(ZONE): dnskey_rrset}
    try:
        dns.dnssec.validate(answer_rrset, rrsig_rrset, keys)
        print("DNSSEC Validation    : VALID")
        print("Failure point        : None")
        return True
    except ImportError as exc:
        if "cryptography" in str(exc).lower():
            print("[-] Missing Python dependency: cryptography")
            print("    Install all Q5 dependencies from the repository root:")
            print("      python3 -m pip install -r q5_tampering_demo/requirements.txt")
            raise SystemExit(1) from exc
        raise
    except dns.dnssec.ValidationFailure as exc:
        print("DNSSEC Validation    : INVALID")
        print("Failure point        : RRSIG verification")
        print(f"Failure reason       : {exc}")
        return False


def replace_a_record(old_ip: str, new_ip: str) -> bool:
    if not SIGNED_ZONE.exists():
        print(f"[-] Signed zone not found: {SIGNED_ZONE}")
        print("    Start the container first with: docker compose up -d")
        return False

    changed = False
    new_lines = []
    pattern = re.compile(r"(\s+IN\s+A\s+)" + re.escape(old_ip) + r"\s*$")

    for line in SIGNED_ZONE.read_text().splitlines(keepends=True):
        if "RRSIG" not in line and pattern.search(line):
            line = pattern.sub(r"\g<1>" + new_ip, line.rstrip("\n")) + "\n"
            changed = True
        new_lines.append(line)

    if changed:
        SIGNED_ZONE.write_text("".join(new_lines))
    return changed


def restore_zone() -> None:
    if replace_a_record(TAMPERED_IP, ORIGINAL_IP):
        reload_bind(silent=True)
        print("[+] Restored previously tampered zone")


def reload_bind(silent: bool = False) -> None:
    if not silent:
        print("[*] Reloading BIND zone data...")
    subprocess.run(
        ["docker", "compose", "exec", "-T", "bind9", "pkill", "-HUP", "named"],
        cwd=DEMO_DIR,
        check=False,
        text=True,
        capture_output=True,
    )
    time.sleep(2)


def main() -> int:
    print("=" * 68)
    print("Q5: Docker/BIND DNSSEC Tampering Demo")
    print(f"Zone   : {ZONE}")
    print(f"Target : {TARGET} A")
    print(f"Server : {SERVER}:{PORT}")
    print("=" * 68)

    if not wait_for_bind():
        print("\n[-] BIND is not reachable. Start it first:")
        print("    cd q5_tampering_demo")
        print("    docker compose up -d")
        return 1

    restore_zone()

    print("\n[Phase 1] Before tampering")
    run_dig("before tampering")
    valid_before = validate_local_rrsig("Custom validator BEFORE tampering")
    if not valid_before:
        print("\n[-] The clean signed zone did not validate. Recreate the container.")
        return 1

    print("\n[Phase 2] Tampering signed zone without re-signing")
    if not replace_a_record(ORIGINAL_IP, TAMPERED_IP):
        print(f"[-] Could not find {ORIGINAL_IP}; the zone may already be tampered.")
        return 1
    print(f"[+] Changed {TARGET} A from {ORIGINAL_IP} to {TAMPERED_IP}")
    print("[+] Existing RRSIG records were left unchanged")
    reload_bind()

    print("\n[Phase 3] After tampering")
    run_dig("after tampering")
    valid_after = validate_local_rrsig("Custom validator AFTER tampering")

    print("\n" + "=" * 68)
    print("Summary")
    print("=" * 68)
    print(f"Before : {ORIGINAL_IP} with matching RRSIG -> VALID")
    print(f"After  : {TAMPERED_IP} with old RRSIG -> {'VALID' if valid_after else 'INVALID'}")
    print("Response accepted?   : " + ("YES" if valid_after else "NO"))
    print("Failure point        : " + ("None" if valid_after else "RRSIG verification"))
    print("\nExplanation:")
    print("  The A RRset was changed after signing. DNSSEC validation recomputes")
    print("  the signature input from the returned RRset, so the old RRSIG no")
    print("  longer matches the modified data. A validating resolver rejects it")
    print("  and does not set the ad flag.")

    return 0 if valid_before and not valid_after else 1


if __name__ == "__main__":
    raise SystemExit(main())
