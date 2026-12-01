#!/bin/sh
set -eu
cd "$(dirname "$0")"

if [ -n "${COMPOSE_CLI:-}" ]; then
    compose() { "$COMPOSE_CLI" -f compose.hdfs.yaml "$@"; }
else
    compose() { docker compose -f compose.hdfs.yaml "$@"; }
fi

python3 init_hdfs.py
compose config --quiet
compose build kdc ldap
compose up -d --wait --wait-timeout 240
compose ps
