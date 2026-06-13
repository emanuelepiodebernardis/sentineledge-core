#!/usr/bin/env bash
# Generate a local CA + server cert for the demo broker. Self-signed; for a real
# deployment use your org PKI. Run from deploy/mosquitto/.
set -euo pipefail
mkdir -p certs && cd certs
openssl req -new -x509 -days 365 -nodes -keyout ca.key -out ca.crt \
  -subj "/CN=SentinelEdge-CA"
openssl req -new -nodes -keyout server.key -out server.csr \
  -subj "/CN=broker"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -out server.crt
rm -f server.csr
echo "certs generated in $(pwd)"
