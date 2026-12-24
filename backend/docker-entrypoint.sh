#!/bin/sh
set -eu

DATA_DIR="${DATA_DIR:-/app/data}"
POLICY_PATH="${POLICY_PATH:-/app/data/policy.yaml}"
EXAMPLE_POLICY="/app/config/example_policy.yaml"
ADAPTER="${DATABASE_ADAPTER:-postgres}"

mkdir -p "$DATA_DIR"
policy_dir=$(dirname "$POLICY_PATH")
mkdir -p "$policy_dir"

if [ ! -f "$POLICY_PATH" ]; then
  if [ "$ADAPTER" = "snowflake" ]; then
    DATABASE_NAME="${SNOWFLAKE_DATABASE:-UNCONFIGURED}"
    SCHEMA_NAME="${SNOWFLAKE_SCHEMA:-PUBLIC}"
    cat > "$POLICY_PATH" <<EOF
version: 1
name: onboarded_${DATABASE_NAME}
example: false
dialect_default: snowflake
default_k: 5
quoted_identifiers: true
catalog:
  database: ${DATABASE_NAME}
  schema: ${SCHEMA_NAME}
denied_objects: []
allowed_tables: {}
EOF
  else
    if [ ! -f "$EXAMPLE_POLICY" ]; then
      echo "Example policy is missing at $EXAMPLE_POLICY" >&2
      exit 1
    fi
    cp "$EXAMPLE_POLICY" "$POLICY_PATH"
  fi
fi

exec uvicorn privacy_gateway.main:app --host 0.0.0.0 --port 8000
