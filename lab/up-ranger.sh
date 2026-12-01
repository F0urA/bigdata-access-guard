#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077

if [ -n "${COMPOSE_CLI:-}" ]; then
    compose() { "$COMPOSE_CLI" -f compose.ranger.yaml "$@"; }
else
    compose() { docker compose -f compose.ranger.yaml "$@"; }
fi

upstream=${RANGER_SOURCE_DIR:-state/ranger-source}
if [ ! -d "$upstream/.git" ]; then
    mkdir -p state
    git clone --depth 1 --branch release-ranger-2.7.0 https://github.com/apache/ranger.git "$upstream"
fi
test "$(git -C "$upstream" rev-parse HEAD)" = 0e12d7317169d1e4c7f9712f4ae17baf6aeeed1e
docker network inspect ubi148-backend >/dev/null
python3 init_ranger.py "$upstream/dev-support/ranger-docker/scripts/ranger-admin-install-postgres.properties"
compose config --quiet
compose up -d ranger-db ranger
compose ps
