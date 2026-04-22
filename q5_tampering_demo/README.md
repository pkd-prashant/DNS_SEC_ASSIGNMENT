# Q5: DNSSEC Tampering Demonstration

This folder contains the pending Q5 solution. It shows how DNSSEC detects data that was modified without being re-signed.

The main runnable demo is `local_tamper_demo.py`, a Docker/BIND setup similar to a SEED-lab environment. It signs a local `example.edu` zone, edits the signed zone without re-signing, reloads BIND, and shows RRSIG validation failure.

The script performs the assignment flow in a reproducible way:

1. Fetches a DNSSEC-signed answer RRset, RRSIG, DNSKEY, and parent DS.
2. Validates the original response using the Q1 DNSSEC validation functions.
3. Intentionally tampers with either the answer record or the RRSIG.
4. Runs validation again and prints the exact failure point.

## Setup

From the repository root:

```bash
cd /Users/prashantdubey/dnssec_assignment
python3 -m venv .venv
source .venv/bin/activate
pip install -r q5_tampering_demo/requirements.txt
```

If `dnspython` is already installed globally, the virtual environment step is optional.

For the Docker/BIND demo, make sure Docker Desktop or the Docker daemon is running before `docker compose up -d`.

Quick dependency check:

```bash
python3 -c "import dns; print(dns.__version__)"
python3 -c "import cryptography; print(cryptography.__version__)"
```

## Run The Docker/BIND Demo

This is the recommended Q5 run because it matches the assignment's "local DNS + tampered records" requirement.

Start the local authoritative DNS server:

```bash
cd /Users/prashantdubey/dnssec_assignment/q5_tampering_demo
docker compose up -d
```

On Apple Silicon Macs, the BIND image may run under `linux/amd64` emulation. The compose file pins that platform so Docker does not print a host-platform mismatch warning.

The container does the following automatically:

1. Generates a ZSK and KSK for `example.edu`.
2. Appends DNSKEY records to the unsigned zone.
3. Signs the zone with `dnssec-signzone`.
4. Serves the signed zone on `127.0.0.1:5300`.

Run the tampering demo:

```bash
python3 local_tamper_demo.py
```

What the script does:

1. Queries `www.example.edu A` before tampering.
2. Verifies the A-record RRSIG using the zone DNSKEY.
3. Changes `www.example.edu A` from `192.0.2.1` to `10.0.0.99` inside `zones/example.edu.zone.signed`.
4. Reloads BIND without re-signing.
5. Queries again and shows DNSSEC validation failing at `RRSIG verification`.

Stop the container:

```bash
docker compose down
```

Generated files in `zones/`:

- `example.edu.zone.signed`
- `Kexample.edu.*.key`
- `Kexample.edu.*.private`
- `dsset-example.edu.`

These are produced by the container when it signs the zone. The source zone is `zones/example.edu.zone`; the generated files can be recreated by running `docker compose up -d` again.

## Standard Tool Commands For The Docker Demo

Before running `local_tamper_demo.py`, you can manually inspect the clean signed answer:

```bash
dig @127.0.0.1 -p 5300 www.example.edu A +dnssec +multi
```

After the script tampers with the zone, run the same command again:

```bash
dig @127.0.0.1 -p 5300 www.example.edu A +dnssec +multi
```

The authoritative BIND server returns the tampered data plus the old RRSIG. The custom validator rejects it because the old RRSIG no longer matches the modified A RRset.

Expected result:

```text
DNSSEC Validation    : INVALID
Response accepted?   : NO
Failure point        : RRSIG verification
```

Note: this local BIND container is authoritative-only, not a recursive validating resolver, so it will not itself return `SERVFAIL`. It demonstrates the tampered authoritative data, and the custom validator performs the DNSSEC rejection step. With a validating recursive resolver in front of this authority, the tampered answer would normally be rejected and the `ad` flag would not be set.

## Expected Output Summary

The important Q5 report lines are:

```text
DNSSEC Validation    : INVALID
Response accepted?   : NO
Failure point        : RRSIG verification
Failure reason       : Signed data no longer matches the RRSIG/DNSKEY
```

Explanation: DNSSEC signatures cover the complete RRset. If an attacker changes the A record value or corrupts the RRSIG, the signature no longer verifies with the zone's DNSKEY. Because the DNSKEY is chained to the parent DS record, a resolver has cryptographic proof that the modified data is not authentic.
