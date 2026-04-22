#!/bin/sh
# Build a fresh DNSSEC-signed example.edu zone, then start BIND.

set -e

ZONE_DIR=/etc/bind/zones
ZONE_FILE=example.edu.zone
ZONE_NAME=example.edu

cd "$ZONE_DIR"

echo "[*] Cleaning old generated DNSSEC material..."
rm -f K${ZONE_NAME}.*.key K${ZONE_NAME}.*.private dsset-${ZONE_NAME}. "${ZONE_FILE}.signed" "${ZONE_FILE}.tmp"

echo "[*] Generating ZSK with ECDSAP256SHA256..."
ZSK=$(dnssec-keygen -a ECDSAP256SHA256 -n ZONE "$ZONE_NAME")
echo "    ZSK: $ZSK"

echo "[*] Generating KSK with ECDSAP256SHA256..."
KSK=$(dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE "$ZONE_NAME")
echo "    KSK: $KSK"

echo "[*] Appending DNSKEY records to unsigned zone..."
cat "$ZONE_FILE" > "${ZONE_FILE}.tmp"
cat "${ZSK}.key" >> "${ZONE_FILE}.tmp"
cat "${KSK}.key" >> "${ZONE_FILE}.tmp"

echo "[*] Signing ${ZONE_NAME}..."
dnssec-signzone -o "$ZONE_NAME" -f "${ZONE_FILE}.signed" "${ZONE_FILE}.tmp" "$ZSK" "$KSK"
rm -f "${ZONE_FILE}.tmp"
chmod 666 "${ZONE_FILE}.signed"

echo "[*] DS record for report/reference:"
dnssec-dsfromkey "${KSK}.key" || true

mkdir -p /var/cache/bind
chmod 777 /var/cache/bind

echo "[*] Starting named..."
exec named -g -c /etc/bind/named.conf
