# DNS and DNSSEC Programming Assignment 2

CS6903: Network Security, 2025-26  
Department of Computer Science and Engineering, IIT Hyderabad

This repository contains solutions for Questions 1 to 5 of the DNS/DNSSEC programming assignment.

## System Requirements

- Python 3.10 or newer
- `pip`
- Internet access for Q1 to Q4
- Docker Desktop or Docker Engine for Q5
- Optional but useful: `dig`

Python dependencies:

```bash
dnspython
cryptography
```

## Setup

From the repository root:

```bash
cd /Users/prashantdubey/dnssec_assignment
python3 -m venv .venv
source .venv/bin/activate
pip install -r q5_tampering_demo/requirements.txt
```

Verify dependencies:

```bash
python3 -c "import dns; print(dns.__version__)"
python3 -c "import cryptography; print(cryptography.__version__)"
```

The `cryptography` package is required because `dns.dnssec.validate()` performs actual cryptographic signature verification.

## Repository Structure

```text
dnssec_assignment/
  q1_dnssec_validator.py
  q2_recursive_resolver.py
  q3_nsec_handler.py
  q4_key_lifecycle.py
  q5_tampering_demo/
    README.md
    local_tamper_demo.py
    docker-compose.yml
    entrypoint.sh
    named.conf
    requirements.txt
    zones/example.edu.zone
```

## Q1: Reusable DNSSEC Validation Module

File:

```text
q1_dnssec_validator.py
```

Purpose:

- Fetch answer records.
- Fetch DNSKEY records.
- Fetch RRSIG records.
- Fetch DS records from the parent zone.
- Verify RRSIG using DNSKEY.
- Verify DNSKEY using DS.
- Print whether DNSSEC validation is `VALID` or `INVALID`.

Run:

```bash
python3 q1_dnssec_validator.py example.com A
```

Run with a custom resolver:

```bash
python3 q1_dnssec_validator.py example.com A 8.8.8.8
```

Example output summary:

```text
Domain            : example.com
Record            : A
DNSSEC Validation : VALID
Steps:
  DNSKEY retrieved
  RRSIG verified using ZSK
  DS matched parent
```

## Q2: Recursive Resolver With DNSSEC Validation

File:

```text
q2_recursive_resolver.py
```

Purpose:

- Start from the root server.
- Traverse Root to TLD to authoritative server.
- Resolve the requested domain and record type.
- Reuse Q1 validation functions at each DNSSEC step.
- Print the resolution path and DNSSEC status.

Run:

```bash
python3 q2_recursive_resolver.py example.com A
```

Default record type is `A`:

```bash
python3 q2_recursive_resolver.py example.com
```

Example output summary:

```text
Query  : example.com
IP     : 93.184.216.34
DNSSEC : VERIFIED
Path   : . -> com -> example.com
```

## Q3: Secure Handling Of Non-Existent Domains And Types

File:

```text
q3_nsec_handler.py
```

Purpose:

- Detect `NXDOMAIN`.
- Detect `NODATA`, where the domain exists but the requested record type does not.
- Retrieve NSEC or NSEC3 proofs.
- Verify RRSIG over NSEC or NSEC3 records.
- Check whether the proof covers the queried name.

Run with default test cases:

```bash
python3 q3_nsec_handler.py
```

Run a specific query:

```bash
python3 q3_nsec_handler.py mail.example.com TXT
```

Example output summary:

```text
Query  : mail.example.com TXT
Result : DOES NOT EXIST
Proof  : VALID (NSEC)
```

## Q4: DNSSEC Key Lifecycle Analyzer

File:

```text
q4_key_lifecycle.py
```

Purpose:

- Retrieve DNSKEY, RRSIG, and DS records.
- Classify DNSKEY records as KSK or ZSK.
- Detect multiple KSKs or ZSKs.
- Detect old/new key coexistence.
- Detect DS mismatch.
- Report RRSIG expiration timing.

Run with default domains:

```bash
python3 q4_key_lifecycle.py
```

Run with specific domains:

```bash
python3 q4_key_lifecycle.py example.com cloudflare.com google.com
```

Example output summary:

```text
Domain : cloudflare.com
Status : Normal / Rollover Detected / Warning
Observations:
  - KSK count
  - ZSK count
  - DS match status
  - RRSIG timing
```

## Q5: DNSSEC Tampering Detection Demo

Folder:

```text
q5_tampering_demo/
```

Main file:

```text
q5_tampering_demo/local_tamper_demo.py
```

Purpose:

- Start a local BIND authoritative DNS server using Docker.
- Generate DNSSEC ZSK and KSK for `example.edu`.
- Sign the zone using `dnssec-signzone`.
- Query `www.example.edu A` before tampering.
- Validate the original RRSIG successfully.
- Modify the signed zone file without re-signing.
- Query again and show that DNSSEC validation fails at RRSIG verification.

Start the local DNSSEC-enabled BIND server:

```bash
cd /Users/prashantdubey/dnssec_assignment/q5_tampering_demo
docker compose up -d
```

Run the tampering demo:

```bash
python3 local_tamper_demo.py
```

Manual `dig` query:

```bash
dig @127.0.0.1 -p 5300 www.example.edu A +dnssec +multi
```

Stop the container:

```bash
docker compose down
```

Expected Q5 result:

```text
Before : 192.0.2.1 with matching RRSIG -> VALID
After  : 10.0.0.99 with old RRSIG -> INVALID
Response accepted?   : NO
Failure point        : RRSIG verification
```

Important note:

The BIND container is authoritative-only. It serves the signed and later tampered zone data. The custom validator performs DNSSEC validation and rejects the tampered response. A validating recursive resolver in front of this authoritative server would normally reject the tampered answer and would not set the `ad` flag.

## Cleaning Generated Q5 Files

During Q5 execution, Docker/BIND generates files inside `q5_tampering_demo/zones/`:

```text
example.edu.zone.signed
Kexample.edu.*.key
Kexample.edu.*.private
dsset-example.edu.
```

These files are generated artifacts. They can be recreated by running:

```bash
docker compose up -d
```

The source zone file is:

```text
q5_tampering_demo/zones/example.edu.zone
```

## Suggested Execution Order

From the repository root:

```bash
python3 q1_dnssec_validator.py example.com A
python3 q2_recursive_resolver.py example.com A
python3 q3_nsec_handler.py mail.example.com TXT
python3 q4_key_lifecycle.py example.com cloudflare.com
```

Then run Q5:

```bash
cd q5_tampering_demo
docker compose up -d
python3 local_tamper_demo.py
docker compose down
```

## Troubleshooting

If Python says `No module named 'dns'`, install dependencies:

```bash
python3 -m pip install -r q5_tampering_demo/requirements.txt
```

If Python says `DNSSEC validation requires python cryptography`, install dependencies again:

```bash
python3 -m pip install -r q5_tampering_demo/requirements.txt
```

If Docker says it cannot connect to the daemon, start Docker Desktop and retry:

```bash
docker compose up -d
```

On Apple Silicon Macs, the BIND image runs as `linux/amd64`. The compose file already pins this platform.
