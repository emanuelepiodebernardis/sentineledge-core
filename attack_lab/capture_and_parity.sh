#!/usr/bin/env bash
# =============================================================================
# capture_and_parity.sh — produce a REAL PCAP, run Zeek, compute parity
# =============================================================================
# Captures live traffic on an interface you OWN while generating benign + attack
# traffic against a target you OWN, builds the Zeek conn.log, and prints the
# train/serve feature-parity number (FlowBuilder vs Zeek on the SAME packets).
#
#   ONLY run against hosts/networks you are authorised to test.
#
# Usage:
#   sudo IFACE=docker0 TARGET=172.17.0.2 ./capture_and_parity.sh
#   sudo IFACE=eth0    TARGET=10.0.0.50  DETECTOR=kan MODEL=../data/kan_params.npz \
#        ./capture_and_parity.sh
#
# Env:
#   IFACE     capture interface (e.g. docker0, eth0, br-xxxx)        [required]
#   TARGET    IP you own to send benign + scan traffic to            [required]
#   SECONDS_  capture warmup/drain seconds (default 2)
#   OUT       output basename (default capture)
#   DETECTOR  lightgbm | kan | rf | ...        (default lightgbm)
#   MODEL     path to model    (default ../data/binary_lightgbm.joblib)
#   DO_DOS    set to 1 to also run the DoS flood (authorised only)
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

IFACE="${IFACE:?set IFACE=<interface> (e.g. docker0, eth0). See: ip -br link}"
TARGET="${TARGET:?set TARGET=<ip you own> to receive benign+scan traffic}"
OUT="${OUT:-capture}"
DETECTOR="${DETECTOR:-lightgbm}"
MODEL="${MODEL:-$ROOT/data/binary_lightgbm.joblib}"
WARM="${SECONDS_:-2}"

PCAP="$HERE/${OUT}.pcap"
CONNLOG="$HERE/conn.log"

echo "[capture] interface=$IFACE target=$TARGET out=$PCAP"
echo "[capture] AUTHORISED TARGETS ONLY."

command -v tcpdump >/dev/null || { echo "install tcpdump"; exit 1; }

# 1) start capture in the background
tcpdump -i "$IFACE" -w "$PCAP" -U &
TCPDUMP_PID=$!
trap 'kill "$TCPDUMP_PID" 2>/dev/null || true' EXIT
sleep "$WARM"

# 2) generate traffic: benign baseline, then a scan (and optionally DoS)
echo "[capture] generating benign traffic..."
bash "$HERE/gen_benign.sh" "$TARGET" || true
echo "[capture] generating scan traffic..."
bash "$HERE/run_scan.sh" "$TARGET" || true
if [ "${DO_DOS:-0}" = "1" ]; then
  echo "[capture] generating DoS traffic..."
  bash "$HERE/run_dos.sh" "$TARGET" || true
fi

# 3) drain + stop capture
sleep "$WARM"
kill "$TCPDUMP_PID" 2>/dev/null || true
trap - EXIT
sleep 1
echo "[capture] saved $PCAP ($(du -h "$PCAP" | cut -f1))"

# 4) Zeek -> conn.log  (native zeek if present, else the official docker image)
echo "[zeek] building conn.log..."
cd "$HERE"
if command -v zeek >/dev/null; then
  zeek -r "$PCAP"
elif command -v docker >/dev/null; then
  docker run --rm -v "$HERE:/pcap" -w /pcap zeek/zeek:latest zeek -r "$(basename "$PCAP")"
else
  echo "[zeek] neither 'zeek' nor 'docker' found. Install Zeek (https://zeek.org)"
  echo "       or run: docker run --rm -v \$PWD:/pcap -w /pcap zeek/zeek zeek -r ${OUT}.pcap"
  exit 1
fi
[ -f "$CONNLOG" ] || { echo "[zeek] conn.log not produced"; exit 1; }
echo "[zeek] wrote $CONNLOG ($(wc -l < "$CONNLOG") lines)"

# 5) the parity number
echo "[parity] FlowBuilder vs Zeek on the same packets..."
cd "$ROOT"
PYTHONPATH=. python scripts/run_parity.py \
  --pcap "$PCAP" --conn-log "$CONNLOG" \
  --detector "$DETECTOR" --model "$MODEL"
