
"""
Q1: DNSSEC Validation Module
CS6903: Network Security, 2025-26 | IIT Hyderabad

A reusable DNSSEC validation module that:
  - Retrieves answer records, DNSKEY, RRSIG, DS
  - Verifies RRSIG using DNSKEY (ZSK)
  - Verifies DNSKEY using DS (chain of trust)

Usage:
    python3 q1_dnssec_validator.py <domain> <record_type>
    python3 q1_dnssec_validator.py example.com A
"""

import sys
import dns.resolver
import dns.dnssec
import dns.name
import dns.rdatatype
import dns.query
import dns.message
import dns.flags
import dns.exception






DEFAULT_RESOLVER   = "8.8.8.8"
UDP_TIMEOUT        = 5
TCP_TIMEOUT        = 10






def _raw_query(qname: str, rdtype: str, resolver_ip: str = DEFAULT_RESOLVER):
    """
    Send a raw DNS query with the DO (DNSSEC OK) bit set.
    Tries UDP first; falls back to TCP if the response is truncated
    (TC bit set) or if UDP times out — important for large DNSSEC
    responses that exceed 512 bytes.

    Returns a dns.message.Message, or None on failure.
    """
    request = dns.message.make_query(qname, rdtype, want_dnssec=True)
    request.flags |= dns.flags.RD

    try:
        response = dns.query.udp(request, resolver_ip, timeout=UDP_TIMEOUT)

        if response.flags & dns.flags.TC:
            print(f"    [!] UDP response truncated, retrying over TCP...")
            response = dns.query.tcp(request, resolver_ip, timeout=TCP_TIMEOUT)
        return response
    except dns.exception.Timeout:

        try:
            print(f"    [!] UDP timed out, retrying over TCP...")
            response = dns.query.tcp(request, resolver_ip, timeout=TCP_TIMEOUT)
            return response
        except Exception as e:
            print(f"    [-] TCP query also failed: {e}")
            return None
    except Exception as e:
        print(f"    [-] Query failed: {e}")
        return None


def _make_stub_resolver(resolver_ip: str = DEFAULT_RESOLVER):
    """
    Build a dns.resolver.Resolver that uses the given upstream
    nameserver and requests DNSSEC records via EDNS.
    """
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [resolver_ip]
    r.use_edns(0, dns.flags.DO, 4096)
    return r






def fetch_answer_records(domain: str, record_type: str,
                         resolver_ip: str = DEFAULT_RESOLVER):
    """
    Retrieve the actual resource records for *domain* of type *record_type*.

    Returns:
        rrset  : dns.rrset.RRset | None   — the answer RRset
        status : str                      — "OK" | "NXDOMAIN" | "NOANSWER" | "ERROR"
    """
    print(f"\n[STEP 1] Fetching {record_type} records for {domain} ...")

    response = _raw_query(domain, record_type, resolver_ip)
    if response is None:
        print(f"  [-] Could not reach resolver.")
        return None, "ERROR"


    rcode = dns.rcode.to_text(response.rcode())
    if rcode == "NXDOMAIN":
        print(f"  [-] NXDOMAIN — domain {domain!r} does not exist.")
        return None, "NXDOMAIN"
    if rcode != "NOERROR":
        print(f"  [-] Resolver returned {rcode}.")
        return None, "ERROR"


    rdtype_val = dns.rdatatype.from_text(record_type)
    answer_rrset = None
    for rrset in response.answer:
        if rrset.rdtype == rdtype_val:
            answer_rrset = rrset
            break

    if answer_rrset is None:
        print(f"  [-] No {record_type} records in answer section.")
        return None, "NOANSWER"

    print(f"  [+] Found {len(answer_rrset)} {record_type} record(s):")
    for rdata in answer_rrset:
        print(f"      {domain}  →  {rdata}")
    return answer_rrset, "OK"






def fetch_dnskey(domain: str, resolver_ip: str = DEFAULT_RESOLVER):
    """
    Retrieve DNSKEY records for *domain*.

    A zone publishes two kinds of DNSKEY:
      • ZSK (Zone Signing Key) — flags = 256  — signs zone RRsets
      • KSK (Key Signing Key)  — flags = 257  — signs the DNSKEY RRset itself
                                                 and is hashed into the DS record

    Returns:
        keys         : dict  {dns.name.Name → RRset}  (for dns.dnssec.validate)
        dnskey_rrset : RRset | None
        dnskey_rrsig : RRset | None   (RRSIG covering DNSKEY — signed by KSK)
    """
    print(f"\n[STEP 2] Fetching DNSKEY records for {domain} ...")

    response = _raw_query(domain, "DNSKEY", resolver_ip)
    if response is None:
        print("  [-] Could not retrieve DNSKEY.")
        return None, None, None

    dnskey_rrset  = None
    dnskey_rrsig  = None
    name_obj      = dns.name.from_text(domain)

    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.DNSKEY and rrset.name == name_obj:
            dnskey_rrset = rrset
        elif rrset.rdtype == dns.rdatatype.RRSIG:

            for sig in rrset:
                if sig.type_covered == dns.rdatatype.DNSKEY:
                    dnskey_rrsig = rrset

    if dnskey_rrset is None:
        print("  [-] No DNSKEY records found.")
        return None, None, None

    keys = {name_obj: dnskey_rrset}

    print(f"  [+] Found {len(dnskey_rrset)} DNSKEY record(s):")
    for rdata in dnskey_rrset:
        ktype = "KSK" if rdata.flags == 257 else "ZSK"
        print(f"      [{ktype}]  flags={rdata.flags}  "
              f"algorithm={rdata.algorithm}  "
              f"key_tag={dns.dnssec.key_id(rdata)}")

    if dnskey_rrsig:
        print(f"  [+] DNSKEY RRSIG found (KSK self-signature present).")

    return keys, dnskey_rrset, dnskey_rrsig






def fetch_rrsig(domain: str, record_type: str,
                resolver_ip: str = DEFAULT_RESOLVER):
    """
    Retrieve the RRSIG record(s) that cover the *record_type* RRset
    for *domain*.

    Returns:
        answer_rrset : RRset | None   — the data records
        rrsig_rrsets : list[RRset]    — covering RRSIG(s)  (may be multiple)
    """
    print(f"\n[STEP 3] Fetching RRSIG for {domain} {record_type} ...")

    response = _raw_query(domain, record_type, resolver_ip)
    if response is None:
        print("  [-] Could not retrieve RRSIG.")
        return None, []

    rdtype_val   = dns.rdatatype.from_text(record_type)
    answer_rrset = None
    rrsig_rrsets = []

    for rrset in response.answer:
        if rrset.rdtype == rdtype_val:
            answer_rrset = rrset
        elif rrset.rdtype == dns.rdatatype.RRSIG:

            covering = [r for r in rrset if r.type_covered == rdtype_val]
            if covering:
                rrsig_rrsets.append(rrset)

    if not rrsig_rrsets:
        print(f"  [-] No RRSIG found covering {record_type}.")
        return answer_rrset, []

    print(f"  [+] Found {len(rrsig_rrsets)} covering RRSIG RRset(s):")
    for rrset in rrsig_rrsets:
        for sig in rrset:
            print(f"      covers={dns.rdatatype.to_text(sig.type_covered)}  "
                  f"algorithm={sig.algorithm}  "
                  f"key_tag={sig.key_tag}  "
                  f"signer={sig.signer}  "
                  f"expiry={sig.expiration}")
    return answer_rrset, rrsig_rrsets






def fetch_ds_from_parent(domain: str, resolver_ip: str = DEFAULT_RESOLVER):
    """
    Retrieve the DS (Delegation Signer) record published in the
    *parent* zone for *domain*.

    The DS record contains a cryptographic hash of the child zone's
    KSK and anchors the chain of trust from parent → child.

    Returns:
        ds_rrset : RRset | None
    """
    print(f"\n[STEP 4] Fetching DS record for {domain} from parent zone ...")

    response = _raw_query(domain, "DS", resolver_ip)
    if response is None:
        print("  [-] Could not retrieve DS record.")
        return None

    name_obj = dns.name.from_text(domain)
    ds_rrset = None


    for section in (response.answer, response.authority):
        for rrset in section:
            if rrset.rdtype == dns.rdatatype.DS and rrset.name == name_obj:
                ds_rrset = rrset
                break
        if ds_rrset:
            break

    if ds_rrset is None:
        print(f"  [-] No DS record found for {domain}.")
        return None

    print(f"  [+] Found {len(ds_rrset)} DS record(s):")
    for rdata in ds_rrset:
        print(f"      key_tag={rdata.key_tag}  "
              f"algorithm={rdata.algorithm}  "
              f"digest_type={rdata.digest_type}  "
              f"digest={rdata.digest.hex()[:24]}...")
    return ds_rrset






def verify_rrsig_with_dnskey(answer_rrset, rrsig_rrsets: list, keys: dict):
    """
    Cryptographically verify the RRSIG over *answer_rrset* using
    the public DNSKEY (ZSK) contained in *keys*.

    Strategy: try every covering RRSIG until one validates.
    This is correct DNSSEC behaviour — multiple RRSIGs may exist
    during key rollovers and only one needs to validate.

    Returns:
        True  if at least one RRSIG validates successfully.
        False if all RRSIGs fail or inputs are missing.
    """
    print(f"\n[STEP 5] Verifying RRSIG using DNSKEY (ZSK) ...")

    if not answer_rrset or not rrsig_rrsets or not keys:
        print("  [-] Insufficient data for RRSIG verification.")
        return False

    for idx, rrsig_rrset in enumerate(rrsig_rrsets):
        try:
            dns.dnssec.validate(answer_rrset, rrsig_rrset, keys)
            print(f"  [+] RRSIG #{idx + 1} validated successfully using ZSK.")
            return True
        except dns.dnssec.ValidationFailure as vf:
            print(f"  [!] RRSIG #{idx + 1} failed: {vf}")
        except Exception as e:
            print(f"  [!] Unexpected error on RRSIG #{idx + 1}: {e}")

    print("  [-] All RRSIG(s) failed verification.")
    return False






def verify_dnskey_with_ds(domain: str, dnskey_rrset, ds_rrset):
    """
    Verify the chain of trust step:
        Parent DS digest  ==  hash(child KSK)

    For each DS record, compute the expected digest of every KSK
    (flags=257) and compare.  A single match is sufficient.

    Returns:
        True  if any KSK hashes to a matching DS record.
        False otherwise.
    """
    print(f"\n[STEP 6] Verifying DNSKEY → DS chain of trust for {domain} ...")

    if not dnskey_rrset or not ds_rrset:
        print("  [-] Missing DNSKEY or DS records.")
        return False

    name_obj = dns.name.from_text(domain)

    for ds_rdata in ds_rrset:
        for dnskey_rdata in dnskey_rrset:

            if dnskey_rdata.flags != 257:
                continue
            try:
                computed = dns.dnssec.make_ds(
                    name_obj, dnskey_rdata, ds_rdata.digest_type
                )
                if (computed.key_tag == ds_rdata.key_tag and
                        computed.digest == ds_rdata.digest):
                    print(f"  [+] KSK (key_tag={ds_rdata.key_tag}) matches "
                          f"DS record in parent zone.")
                    print(f"  [+] Chain of trust established: "
                          f"Parent DS  →  Child KSK.")
                    return True
            except Exception as e:
                print(f"  [!] DS computation error: {e}")

    print("  [-] No KSK matched any DS record.")
    return False






def verify_dnskey_self_signature(keys: dict, dnskey_rrset,
                                 dnskey_rrsig):
    """
    The DNSKEY RRset itself is signed by the KSK.
    Verifying this ensures the DNSKEY we fetched hasn't been tampered
    with in transit (before we trust the chain further).

    This step is optional for Q1 but strengthens the validation.
    """
    print(f"\n[BONUS] Verifying DNSKEY self-signature (KSK → DNSKEY) ...")

    if not dnskey_rrsig or not keys:
        print("  [!] No DNSKEY RRSIG available — skipping self-sig check.")
        return False

    try:
        dns.dnssec.validate(dnskey_rrset, dnskey_rrsig, keys)
        print("  [+] DNSKEY self-signature verified (KSK signed its own RRset).")
        return True
    except dns.dnssec.ValidationFailure as vf:
        print(f"  [-] DNSKEY self-signature FAILED: {vf}")
        return False
    except Exception as e:
        print(f"  [-] Error verifying DNSKEY self-signature: {e}")
        return False






def validate_dnssec(domain: str, record_type: str,
                    resolver_ip: str = DEFAULT_RESOLVER) -> dict:
    """
    Full DNSSEC validation for *domain* / *record_type*.

    This is the single function that Q2, Q3, Q4 import and call.

    Parameters:
        domain      : e.g. "example.com"
        record_type : e.g. "A", "AAAA", "MX"
        resolver_ip : upstream resolver (default 8.8.8.8;
                      override to point at a local server for Q5)

    Returns a dict:
        {
          "domain"         : str,
          "record_type"    : str,
          "valid"          : bool,
          "steps"          : list[str],   # completed steps
          "failure_reason" : str | None,
          "records"        : list[str],   # human-readable answer records
        }
    """
    print("\n" + "═" * 62)
    print(f"  DNSSEC VALIDATION")
    print(f"  Domain      : {domain}")
    print(f"  Record Type : {record_type}")
    print(f"  Resolver    : {resolver_ip}")
    print("═" * 62)

    steps  = []
    result = {
        "domain"         : domain,
        "record_type"    : record_type,
        "valid"          : False,
        "steps"          : steps,
        "failure_reason" : None,
        "records"        : [],
    }


    answer_rrset, status = fetch_answer_records(domain, record_type,
                                                resolver_ip)
    if status == "NXDOMAIN":
        result["failure_reason"] = "NXDOMAIN — domain does not exist"
        return result
    if answer_rrset is None:
        result["failure_reason"] = f"No {record_type} records found"
        return result
    result["records"] = [str(r) for r in answer_rrset]


    keys, dnskey_rrset, dnskey_rrsig = fetch_dnskey(domain, resolver_ip)
    if keys is None:
        result["failure_reason"] = "Failed to retrieve DNSKEY"
        return result
    steps.append("DNSKEY retrieved")


    answer_rrset_signed, rrsig_rrsets = fetch_rrsig(domain, record_type,
                                                     resolver_ip)
    if not rrsig_rrsets:
        result["failure_reason"] = f"No RRSIG found for {record_type}"
        return result


    target_rrset = answer_rrset_signed if answer_rrset_signed else answer_rrset


    ds_rrset = fetch_ds_from_parent(domain, resolver_ip)
    if ds_rrset is None:
        result["failure_reason"] = "Failed to retrieve DS from parent zone"
        return result


    if not verify_rrsig_with_dnskey(target_rrset, rrsig_rrsets, keys):
        result["failure_reason"] = "RRSIG verification failed using ZSK"
        return result
    steps.append("RRSIG verified using ZSK")


    if not verify_dnskey_with_ds(domain, dnskey_rrset, ds_rrset):
        result["failure_reason"] = "DS verification failed — KSK not matched"
        return result
    steps.append("DS matched parent")


    self_sig_ok = verify_dnskey_self_signature(keys, dnskey_rrset, dnskey_rrsig)
    if self_sig_ok:
        steps.append("DNSKEY self-signature verified (KSK)")

    result["valid"] = True
    return result






def print_result(result: dict):
    """Print the final validation result in the assignment's required format."""
    print("\n" + "═" * 62)
    print(f"  Domain            : {result['domain']}")
    print(f"  Record            : {result['record_type']}")
    status = "VALID" if result["valid"] else "INVALID"
    print(f"  DNSSEC Validation : {status}")

    if result["records"]:
        print(f"\n  Answer Record(s):")
        for rec in result["records"]:
            print(f"      {rec}")

    if result["steps"]:
        print(f"\n  Steps:")
        for step in result["steps"]:
            print(f"      ✓ {step}")

    if result["failure_reason"]:
        print(f"\n  Failure Reason:")
        print(f"      ✗ {result['failure_reason']}")

    print("═" * 62 + "\n")






if __name__ == "__main__":
    if len(sys.argv) == 3:
        _domain      = sys.argv[1]
        _record_type = sys.argv[2].upper()
    elif len(sys.argv) == 4:
        _domain      = sys.argv[1]
        _record_type = sys.argv[2].upper()
        DEFAULT_RESOLVER = sys.argv[3]
    elif len(sys.argv) == 1:

        _domain      = "example.com"
        _record_type = "A"
    else:
        print("Usage:")
        print("  python3 q1_dnssec_validator.py <domain> <record_type>")
        print("  python3 q1_dnssec_validator.py <domain> <record_type> <resolver_ip>")
        print("Example:")
        print("  python3 q1_dnssec_validator.py example.com A")
        print("  python3 q1_dnssec_validator.py example.com A 127.0.0.1")
        sys.exit(1)

    res = validate_dnssec(_domain, _record_type)
    print_result(res)
