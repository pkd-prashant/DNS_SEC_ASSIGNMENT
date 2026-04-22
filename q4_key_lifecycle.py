
"""
Q4: DNSSEC Key Lifecycle Analyzer
CS6903: Network Security, 2025-26 | IIT Hyderabad

Analyzes real-world DNSSEC key lifecycle by detecting:
  - Multiple KSKs / ZSKs (rollover in progress)
  - Old and new key coexistence
  - DS mismatches between parent and child zone
  - RRSIG expiry / near-expiry warnings

Uses Q1 functions (fetch_dnskey, fetch_ds_from_parent, fetch_rrsig)
for all record retrieval.

Usage:
    python3 q4_key_lifecycle.py [domain1] [domain2] ...
    python3 q4_key_lifecycle.py example.com cloudflare.com
"""

import sys
import dns.message
import dns.query
import dns.rdatatype
import dns.dnssec
import dns.exception
import dns.flags
from datetime import datetime, timezone




sys.path.insert(0, '.')
sys.path.insert(0, '..')

from q1_dnssec_validator import (
    fetch_dnskey,
    fetch_ds_from_parent,
    fetch_rrsig,
    verify_dnskey_with_ds,
    DEFAULT_RESOLVER,
)






def retrieve_and_classify_dnskeys(domain: str,
                                  resolver_ip: str = DEFAULT_RESOLVER
                                  ) -> dict:
    """
    Retrieve all DNSKEY records for *domain* and classify each as
    KSK (flags=257) or ZSK (flags=256).

    Returns a dict:
        {
          "keys"    : keys dict (for dnssec.validate),
          "rrset"   : RRset,
          "ksks"    : list of key_info dicts,
          "zsks"    : list of key_info dicts,
          "all"     : list of all key_info dicts,
        }
    or None on failure.

    key_info dict:
        { key_tag, algorithm, flags, type: "KSK"|"ZSK", rdata }
    """
    print(f"\n[STEP 1] Retrieving DNSKEY records for {domain} ...")

    keys, dnskey_rrset, _ = fetch_dnskey(domain, resolver_ip)
    if keys is None or dnskey_rrset is None:
        print(f"  [-] Failed to retrieve DNSKEY for {domain}.")
        return None

    ksks, zsks, all_keys = [], [], []

    for rdata in dnskey_rrset:
        key_tag  = dns.dnssec.key_id(rdata)
        key_type = "KSK" if rdata.flags == 257 else "ZSK"
        info = {
            "key_tag"   : key_tag,
            "algorithm" : int(rdata.algorithm),
            "flags"     : rdata.flags,
            "type"      : key_type,
            "rdata"     : rdata,
        }
        all_keys.append(info)
        (ksks if key_type == "KSK" else zsks).append(info)

        print(f"  [{key_type}]  key_tag={key_tag}  "
              f"algorithm={rdata.algorithm}  flags={rdata.flags}")

    print(f"\n  Summary: {len(ksks)} KSK(s), {len(zsks)} ZSK(s)")
    return {
        "keys"  : keys,
        "rrset" : dnskey_rrset,
        "ksks"  : ksks,
        "zsks"  : zsks,
        "all"   : all_keys,
    }






def retrieve_rrsigs_with_timing(domain: str,
                                record_type: str = "DNSKEY",
                                resolver_ip: str = DEFAULT_RESOLVER
                                ) -> list:
    """
    Retrieve RRSIG records for *domain* / *record_type* and annotate
    each with human-readable timing information:
      - inception date
      - expiration date
      - days remaining (negative = already expired)

    Returns a list of rrsig_info dicts:
        { key_tag, algorithm, signer, inception, expiration,
          days_left, expired }
    """
    print(f"\n[STEP 2] Retrieving RRSIG for {domain} {record_type} ...")

    _, rrsig_rrsets = fetch_rrsig(domain, record_type, resolver_ip)
    if not rrsig_rrsets:
        print(f"  [-] No RRSIG found for {domain} {record_type}.")
        return []

    now      = datetime.now(tz=timezone.utc)
    rrsig_infos = []

    for rrsig_rrset in rrsig_rrsets:
        for sig in rrsig_rrset:
            exp_dt   = datetime.fromtimestamp(sig.expiration,
                                              tz=timezone.utc)
            inc_dt   = datetime.fromtimestamp(sig.inception,
                                              tz=timezone.utc)
            days_left = (exp_dt - now).days

            info = {
                "key_tag"    : sig.key_tag,
                "algorithm"  : int(sig.algorithm),
                "signer"     : str(sig.signer).rstrip('.'),
                "inception"  : inc_dt.strftime("%Y-%m-%d"),
                "expiration" : exp_dt.strftime("%Y-%m-%d"),
                "days_left"  : days_left,
                "expired"    : days_left < 0,
            }
            rrsig_infos.append(info)

            timing_label = (
                f"EXPIRED {abs(days_left)} days ago"
                if days_left < 0
                else f"{days_left} days remaining"
            )
            warn = " ⚠ EXPIRING SOON" if 0 <= days_left < 7 else ""
            print(f"  [RRSIG]  key_tag={sig.key_tag}  "
                  f"inception={info['inception']}  "
                  f"expiration={info['expiration']}  "
                  f"({timing_label}){warn}")

    return rrsig_infos






def retrieve_ds_records(domain: str,
                        resolver_ip: str = DEFAULT_RESOLVER) -> list:
    """
    Retrieve DS records from the parent zone for *domain*.

    Returns a list of ds_info dicts:
        { key_tag, algorithm, digest_type, digest_hex }
    """
    print(f"\n[STEP 3] Retrieving DS records for {domain} from parent ...")

    ds_rrset = fetch_ds_from_parent(domain, resolver_ip)
    if ds_rrset is None:
        print(f"  [-] No DS records found for {domain}.")
        return []

    ds_infos = []
    for rdata in ds_rrset:
        info = {
            "key_tag"     : rdata.key_tag,
            "algorithm"   : rdata.algorithm,
            "digest_type" : rdata.digest_type,
            "digest_hex"  : rdata.digest.hex(),
            "rdata"       : rdata,
        }
        ds_infos.append(info)
        print(f"  [DS]  key_tag={rdata.key_tag}  "
              f"algorithm={rdata.algorithm}  "
              f"digest_type={rdata.digest_type}  "
              f"digest={rdata.digest.hex()[:24]}...")

    return ds_infos






def detect_lifecycle_status(domain: str,
                             dnskey_data: dict,
                             ds_infos: list,
                             rrsig_infos: list) -> dict:
    """
    Analyze DNSSEC key lifecycle by examining:
      1. Multiple KSKs → KSK rollover in progress
      2. Multiple ZSKs → ZSK rollover in progress
      3. DS ↔ KSK matching → which KSKs the parent trusts
      4. RRSIG expiry → flag expired or near-expiry signatures

    Returns a lifecycle dict:
        { status, observations, ds_matched, ds_unmatched,
          ksk_count, zsk_count }
    """
    print(f"\n[STEP 4] Analyzing key lifecycle for {domain} ...")

    ksks         = dnskey_data["ksks"]
    zsks         = dnskey_data["zsks"]
    observations = []
    status       = "NORMAL"


    if len(ksks) > 1:
        ksk_tags = [k["key_tag"] for k in ksks]
        observations.append(
            f"Multiple KSKs present — key_tags={ksk_tags} "
            f"(KSK rollover likely in progress)")
        status = "KSK Rollover in Progress"


    if len(zsks) > 1:
        zsk_tags = [z["key_tag"] for z in zsks]
        observations.append(
            f"Multiple ZSKs present — key_tags={zsk_tags} "
            f"(ZSK rollover in progress)")
        if status == "NORMAL":
            status = "ZSK Rollover in Progress"


    print(f"\n  Matching DS records against KSKs ...")
    ds_matched   = []
    ds_unmatched = []
    ds_tag_set   = {d["key_tag"] for d in ds_infos}

    for ksk in ksks:
        if ksk["key_tag"] in ds_tag_set:
            ds_matched.append(ksk["key_tag"])
            print(f"  [+] DS matches KSK key_tag={ksk['key_tag']}")
        else:
            ds_unmatched.append(ksk["key_tag"])
            print(f"  [-] DS does NOT match KSK key_tag={ksk['key_tag']}")

    if ds_matched and ds_unmatched:
        observations.append(
            f"DS matches KSK(s)       : {ds_matched}")
        observations.append(
            f"DS does NOT match KSK(s): {ds_unmatched} "
            f"— new KSK not yet published in parent (rollover)")
        if "KSK Rollover" not in status:
            status = "KSK Rollover in Progress"

    elif ds_matched and not ds_unmatched:
        observations.append(
            f"DS matches all KSK(s) {ds_matched} — chain of trust intact")

    elif not ds_matched and ds_unmatched:
        observations.append(
            f"DS matches NO KSK — chain of trust is BROKEN")
        status = "DNSSEC BROKEN — DS Mismatch"

    elif not ksks and not ds_infos:
        observations.append("No KSK or DS records found")
        status = "DNSSEC NOT CONFIGURED"


    for rrsig in rrsig_infos:
        if rrsig["expired"]:
            observations.append(
                f"RRSIG key_tag={rrsig['key_tag']} "
                f"EXPIRED on {rrsig['expiration']}")
            status = "DNSSEC BROKEN — Expired RRSIG"
        elif rrsig["days_left"] < 7:
            observations.append(
                f"RRSIG key_tag={rrsig['key_tag']} expiring in "
                f"{rrsig['days_left']} day(s) — renew immediately")


    if status == "NORMAL":
        observations.append("Single KSK and ZSK — no rollover detected")
        observations.append("DS matches KSK — chain of trust intact")
        observations.append("All RRSIGs are within validity window")

    return {
        "status"       : status,
        "observations" : observations,
        "ds_matched"   : ds_matched,
        "ds_unmatched" : ds_unmatched,
        "ksk_count"    : len(ksks),
        "zsk_count"    : len(zsks),
    }






def analyze_key_lifecycle(domain: str,
                           resolver_ip: str = DEFAULT_RESOLVER) -> dict:
    """
    Full DNSSEC key lifecycle analysis for *domain*:
      1. Retrieve and classify DNSKEY records
      2. Retrieve RRSIG records with timing info (DNSKEY + A record)
      3. Retrieve DS records from parent
      4. Detect lifecycle status and generate observations

    Returns a result dict suitable for print_result().
    """
    print("\n" + "═" * 62)
    print(f"  DNSSEC Key Lifecycle Analyzer")
    print(f"  Domain   : {domain}")
    print(f"  Resolver : {resolver_ip}")
    print("═" * 62)


    dnskey_data = retrieve_and_classify_dnskeys(domain, resolver_ip)
    if dnskey_data is None:
        return {
            "domain"       : domain,
            "status"       : "ERROR",
            "observations" : ["Could not retrieve DNSKEY records"],
            "ksk_count"    : 0,
            "zsk_count"    : 0,
            "ds_matched"   : [],
            "ds_unmatched" : [],
            "rrsigs"       : [],
        }


    rrsig_dnskey = retrieve_rrsigs_with_timing(domain, "DNSKEY", resolver_ip)


    rrsig_a = retrieve_rrsigs_with_timing(domain, "A", resolver_ip)

    all_rrsigs = rrsig_dnskey + rrsig_a


    ds_infos = retrieve_ds_records(domain, resolver_ip)


    lifecycle = detect_lifecycle_status(
        domain, dnskey_data, ds_infos, all_rrsigs)

    return {
        "domain"       : domain,
        "status"       : lifecycle["status"],
        "observations" : lifecycle["observations"],
        "ksk_count"    : lifecycle["ksk_count"],
        "zsk_count"    : lifecycle["zsk_count"],
        "ds_matched"   : lifecycle["ds_matched"],
        "ds_unmatched" : lifecycle["ds_unmatched"],
        "rrsigs"       : all_rrsigs,
    }






def print_result(result: dict):
    """Print lifecycle analysis in the required assignment format."""
    print("\n" + "═" * 62)
    print(f"  Domain : {result['domain']}")
    print(f"  Status : {result['status']}")
    print(f"\n  Observations:")
    for obs in result["observations"]:
        print(f"    - {obs}")
    print(f"\n  Key Summary:")
    print(f"    KSKs found    : {result['ksk_count']}")
    print(f"    ZSKs found    : {result['zsk_count']}")
    if result["ds_matched"]:
        print(f"    DS matched    : {result['ds_matched']}")
    if result["ds_unmatched"]:
        print(f"    DS unmatched  : {result['ds_unmatched']}")
    if result["rrsigs"]:
        print(f"\n  RRSIG Timing:")
        for r in result["rrsigs"]:
            expired_tag = " [EXPIRED]" if r["expired"] else ""
            print(f"    key_tag={r['key_tag']}  "
                  f"{r['inception']} → {r['expiration']}  "
                  f"({r['days_left']} days left){expired_tag}")
    print("═" * 62 + "\n")






if __name__ == "__main__":

    domains = ["example.com", "cloudflare.com", "google.com"]

    if len(sys.argv) >= 2:
        domains = sys.argv[1:]

    for _domain in domains:
        res = analyze_key_lifecycle(_domain)
        print_result(res)
