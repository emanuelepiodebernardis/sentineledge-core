#!/usr/bin/env bash
# Benign background traffic (TON_IoT: normal).
set -euo pipefail
TARGET="${1:-127.0.0.1}"
echo "[attack_lab] generating benign HTTP/DNS-like traffic toward ${TARGET}"
for i in $(seq 1 50); do
  curl -s -o /dev/null "http://${TARGET}/" || true
  sleep 0.2
done
