#!/usr/bin/env bash
# Generates local development CA + mTLS certs for testing agent <-> server.
set -euo pipefail
OUT_DIR="./certs"
mkdir -p "$OUT_DIR"

openssl req -x509 -newkey rsa:4096 -days 365 -nodes \
  -keyout "$OUT_DIR/ca.key" -out "$OUT_DIR/ca.crt" \
  -subj "/CN=Wardknox-Dev-CA"

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/server.key" -out "$OUT_DIR/server.csr" \
  -subj "/CN=localhost"

openssl x509 -req -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/server.crt" -days 365

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/agent.key" -out "$OUT_DIR/agent.csr" \
  -subj "/CN=wardknox-agent-dev"

openssl x509 -req -in "$OUT_DIR/agent.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/agent.crt" -days 365

echo "Development mTLS certificates created in $OUT_DIR"
