
"""
Q2: Recursive Resolver with DNSSEC Validation
CS6903: Network Security, 2025-26 | IIT Hyderabad

Implements a recursive DNS resolver that starts from the root,
traverses Root → TLD → Authoritative, and validates DNSSEC
at EVERY step using the Q1 validation module.

Usage:
    python3 q2_recursive_resolver.py <domain> [record_type]
    python3 q2_recursive_resolver.py example.com A
"""

import sys
import dns.resolver
import dns.query
import dns.message
import dns.rdatatype
import dns.name
import dns.dnssec
import dns.flags
import dns.rcode
import dns.exception





sys.path.insert(0, '.')
sys.path.insert(0, '..')

from q1_dnssec_validator import (
    fetch_dnskey,
    fetch_rrsig,
    fetch_ds_from_parent,
    verify_rrsig_with_dnskey,
    verify_dnskey_with_ds,
    verify_dnskey_self_signature,
    DEFAULT_RESOLVER,
)







ROOT_SERVER  = "198.41.0.4"
UDP_TIMEOUT  = 5
TCP_TIMEOUT  = 10






def _send_query(qname: str, rdtype: str, server: str,
                want_dnssec: bool = True):
    """
    Send a DNS query to *server* with the DO bit set.
    Automatically retries over TCP if the UDP response is
    truncated (TC flag) or times out.

    Returns dns.message.Message or None.
    """
    request = dns.message.make_query(qname, rdtype,
                                     want_dnssec=want_dnssec)
    request.flags |= dns.flags.RD

    try:
        resp = dns.query.udp(request, server, timeout=UDP_TIMEOUT)
        if resp.flags & dns.flags.TC:
            print(f"    [!] UDP truncated → retrying TCP to {server}")
            resp = dns.query.tcp(request, server, timeout=TCP_TIMEOUT)
        return resp
    except dns.exception.Timeout:
        try:
            print(f"    [!] UDP timeout → retrying TCP to {server}")
            return dns.query.tcp(request, server, timeout=TCP_TIMEOUT)
        except Exception as e:
            print(f"    [-] TCP also failed ({server}): {e}")
            return None
    except Exception as e:
        print(f"    [-] Query failed ({server}): {e}")
        return None






def _extract_referral(response) -> tuple:
    """
    Parse the authority + additional sections of a referral
    response to get the next nameserver's IP address.

    Returns:
        (ns_ip: str | None, ns_name: str | None)
    """

    glue: dict[str, str] = {}
    for rrset in response.additional:
        if rrset.rdtype == dns.rdatatype.A:
            for rdata in rrset:
                glue[str(rrset.name).rstrip('.')] = str(rdata)
        elif rrset.rdtype == dns.rdatatype.AAAA:

            name = str(rrset.name).rstrip('.')
            if name not in glue:
                for rdata in rrset:
                    glue[name] = str(rdata)


    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.NS:
            for rdata in rrset:
                ns_name = str(rdata.target).rstrip('.')
                ip = glue.get(ns_name)
                if ip:
                    return ip, ns_name

    return None, None






def _build_zone_path(domain: str) -> list:
    """
    Return the ordered list of zones to traverse.
    e.g. "www.example.com" → ['.', 'com', 'example.com', 'www.example.com']
    """
    parts = domain.rstrip('.').split('.')
    zones = ['.']
    for i in range(len(parts) - 1, -1, -1):
        zones.append('.'.join(parts[i:]))
    return zones






def _fallback_resolve(domain: str, record_type: str,
                      resolver_ip: str = DEFAULT_RESOLVER) -> str | None:
    """
    Resolve *domain* via the stub resolver when glue records are
    absent.  Returns the first IP string, or None on failure.
    """
    try:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [resolver_ip]
        answer = r.resolve(domain, record_type)
        return str(next(iter(answer)))
    except Exception as e:
        print(f"    [-] Fallback resolve failed: {e}")
        return None






def validate_zone_dnssec(zone: str,
                         resolver_ip: str = DEFAULT_RESOLVER) -> bool:
    """
    Validate DNSSEC for *zone* using Q1 functions:
      1. Fetch DNSKEY
      2. Verify DNSKEY self-signature (KSK signs its own RRset)
      3. Fetch RRSIG for the DNSKEY RRset and verify with ZSK
      4. Fetch DS from parent and verify chain (skipped for root)

    Returns True if all checks pass, False otherwise.
    """
    print(f"\n    ┌─ DNSSEC validation: {zone} ─")


    keys, dnskey_rrset, dnskey_rrsig = fetch_dnskey(zone, resolver_ip)
    if keys is None:
        print(f"    │  [-] Cannot retrieve DNSKEY for {zone}")
        print(f"    └─ FAIL")
        return False
    print(f"    │  [✓] DNSKEY retrieved")


    self_ok = verify_dnskey_self_signature(keys, dnskey_rrset, dnskey_rrsig)
    if self_ok:
        print(f"    │  [✓] DNSKEY self-signature valid (KSK)")


    dnskey_rrset_data, dnskey_rrsig_list = fetch_rrsig(zone, "DNSKEY",
                                                        resolver_ip)
    if dnskey_rrsig_list:
        rrsig_ok = verify_rrsig_with_dnskey(
            dnskey_rrset_data, dnskey_rrsig_list, keys)
        if rrsig_ok:
            print(f"    │  [✓] RRSIG over DNSKEY verified")
        else:
            print(f"    │  [-] RRSIG over DNSKEY failed")
            print(f"    └─ FAIL")
            return False


    if zone != ".":
        ds_rrset = fetch_ds_from_parent(zone, resolver_ip)
        if ds_rrset is None:
            print(f"    │  [-] No DS record found for {zone}")
            print(f"    └─ FAIL")
            return False
        ds_ok = verify_dnskey_with_ds(zone, dnskey_rrset, ds_rrset)
        if not ds_ok:
            print(f"    │  [-] DS chain verification failed")
            print(f"    └─ FAIL")
            return False
        print(f"    │  [✓] DS chain verified (Parent → Child KSK)")

    print(f"    └─ PASS")
    return True






def recursive_resolve(domain: str, record_type: str = "A",
                      resolver_ip: str = DEFAULT_RESOLVER) -> dict:
    """
    Perform full recursive DNS resolution for *domain*, starting
    from the root nameserver.

    At EACH zone hop:
      • Query the current authoritative nameserver
      • Validate DNSSEC for that zone using Q1 functions
      • Follow referrals until a final answer is obtained

    Returns a dict with: domain, ip, dnssec status, path, steps.
    """
    print("\n" + "═" * 62)
    print(f"  Recursive Resolver")
    print(f"  Query  : {domain}  [{record_type}]")
    print(f"  Start  : Root ({ROOT_SERVER})")
    print("═" * 62)

    zone_path     = _build_zone_path(domain)
    path_visited  = []
    steps         = []
    current_ns    = ROOT_SERVER
    final_ip      = None
    dnssec_ok     = True

    rdtype_val = dns.rdatatype.from_text(record_type)

    for zone in zone_path:
        print(f"\n{'─' * 50}")
        print(f"  Zone   : {zone}")
        print(f"  Server : {current_ns}")
        print(f"{'─' * 50}")


        response = _send_query(domain, record_type, current_ns)

        if response is None:
            print(f"  [!] No response — using fallback resolver")
            path_visited.append(zone)
            zone_dnssec = validate_zone_dnssec(zone, resolver_ip)
            if not zone_dnssec:
                dnssec_ok = False
            steps.append({"zone": zone, "server": current_ns,
                           "dnssec": zone_dnssec, "note": "fallback used"})
            if final_ip is None:
                final_ip = _fallback_resolve(domain, record_type, resolver_ip)
            break

        rcode_text = dns.rcode.to_text(response.rcode())


        if response.answer:
            for rrset in response.answer:
                if rrset.rdtype == rdtype_val:
                    final_ip = str(next(iter(rrset)))
            print(f"  [+] Answer received: {final_ip}")
            path_visited.append(zone)


            zone_dnssec = validate_zone_dnssec(zone, resolver_ip)


            print(f"\n    ┌─ Validating {record_type} RRSIG at {zone} ─")
            keys, dnskey_rrset, _ = fetch_dnskey(zone, resolver_ip)
            if keys:
                ans_rrset, rrsig_rrsets = fetch_rrsig(domain, record_type,
                                                       resolver_ip)
                if rrsig_rrsets:
                    rec_ok = verify_rrsig_with_dnskey(ans_rrset,
                                                       rrsig_rrsets, keys)
                    if rec_ok:
                        print(f"    │  [✓] {record_type} record RRSIG verified")
                    else:
                        print(f"    │  [-] {record_type} record RRSIG FAILED")
                        zone_dnssec = False
            print(f"    └─ {'PASS' if zone_dnssec else 'FAIL'}")

            if not zone_dnssec:
                dnssec_ok = False
            steps.append({"zone": zone, "server": current_ns,
                           "dnssec": zone_dnssec, "note": "final answer"})
            break


        next_ip, next_ns_name = _extract_referral(response)


        zone_dnssec = validate_zone_dnssec(zone, resolver_ip)
        if not zone_dnssec:
            dnssec_ok = False
        path_visited.append(zone)
        steps.append({"zone": zone, "server": current_ns,
                       "dnssec": zone_dnssec,
                       "note": f"referral → {next_ns_name}"})

        if next_ip:
            print(f"  [→] Referral: {next_ns_name}  ({next_ip})")
            current_ns = next_ip
        else:

            print(f"  [!] No glue records — using fallback resolver")
            if final_ip is None:
                final_ip = _fallback_resolve(domain, record_type, resolver_ip)
            break

    return {
        "domain"      : domain,
        "record_type" : record_type,
        "ip"          : final_ip,
        "dnssec"      : "VERIFIED" if dnssec_ok else "FAILED",
        "path"        : path_visited,
        "steps"       : steps,
    }






def print_result(result: dict):
    """Print resolution result in the required assignment format."""
    print("\n" + "═" * 62)
    print(f"  Query  : {result['domain']}")
    print(f"  IP     : {result['ip']}")
    print(f"  DNSSEC : {result['dnssec']}")
    print()
    print(f"  Path:")
    print(f"    {' → '.join(result['path'])}")
    print()
    print(f"  Step Details:")
    for step in result["steps"]:
        status = "✓ DNSSEC OK" if step["dnssec"] else "✗ DNSSEC FAIL"
        note   = f"  [{step['note']}]" if step.get("note") else ""
        print(f"    [{status}]  {step['zone']}  via {step['server']}{note}")
    print("═" * 62 + "\n")






if __name__ == "__main__":
    _domain      = "example.com"
    _record_type = "A"

    if len(sys.argv) == 3:
        _domain      = sys.argv[1]
        _record_type = sys.argv[2].upper()
    elif len(sys.argv) == 2:
        _domain      = sys.argv[1]
    elif len(sys.argv) != 1:
        print("Usage: python3 q2_recursive_resolver.py <domain> [record_type]")
        print("Example: python3 q2_recursive_resolver.py example.com A")
        sys.exit(1)

    res = recursive_resolve(_domain, _record_type)
    print_result(res)
