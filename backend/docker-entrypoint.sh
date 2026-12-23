#!/bin/sh
set -eu

DATA_DIR="${DATA_DIR:-/app/data}"
POLICY_PATH="${POLICY_PATH:-/app/data/policy.yaml}"
EXAMPLE_POLICY="/app/config/example_policy.yaml"

mkdir -p "$DATA_DIR"
policy_dir=$(dirname "$POLICY_PATH")
mkdir -p "$policy_dir"

if [ ! -f "$POLICY_PATH" ]; then
  if [ ! -f "$EXAMPLE_POLICY" ]; then
    echo "Example policy is missing at $EXAMPLE_POLICY" >&2
    exit 1
  fi
  cp "$EXAMPLE_POLICY" "$POLICY_PATH"
fi

exec uvicorn privacy_gateway.main:app --host 0.0.0.0 --port 8000
