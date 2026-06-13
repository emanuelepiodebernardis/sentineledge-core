#!/usr/bin/env bash
# Scanning attack (TON_IoT: scanning). Authorised targets only.
set -euo pipefail
TARGET="${1:-10.0.0.0/24}"
echo "[attack_lab] TCP SYN + service scan against ${TARGET}"
echo "[attack_lab] ONLY run against networks you own."
command -v nmap >/dev/null || { echo "install nmap"; exit 1; }
nmap -sS -sV -T4 "${TARGET}"
