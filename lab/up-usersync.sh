#!/bin/sh
set -eu
cd "$(dirname "$0")"
lab=$(pwd)
upstream=${RANGER_SOURCE_DIR:-state/ranger-source}
artifacts=${RANGER_ARTIFACTS_DIR:-state/ranger-artifacts}
test "$(git -C "$upstream" rev-parse HEAD)" = 0e12d7317169d1e4c7f9712f4ae17baf6aeeed1e
runner="$upstream/dev-support/ranger-docker"
if [ -n "${COMPOSE_CLI:-}" ]; then
    compose() { "$COMPOSE_CLI" "$@"; }
else
    compose() { docker compose "$@"; }
fi

(cd "$artifacts" && sha512sum -c ranger-2.7.0-usersync.tar.gz.sha512)
mkdir -p "$runner/dist"
cp "$artifacts/ranger-2.7.0-usersync.tar.gz" "$runner/dist/"
printf '2.7.0\n' >"$runner/dist/version"
docker build --build-arg RANGER_BASE_IMAGE=apache/ranger-base \
  --build-arg RANGER_BASE_VERSION=20250707-1-8 --build-arg USERSYNC_VERSION=2.7.0 \
  -f "$runner/Dockerfile.ranger-usersync" -t ubi148-ranger-usersync:2.7.0 "$runner"

python3 init_usersync.py "$runner/scripts/ranger-usersync-install.properties"
compose -f "$lab/compose.hdfs.yaml" exec -T ldap sh -eu -c '
  if ! ldapsearch -x -LLL -b uid=svc-ranger,ou=people,dc=lab,dc=test -s base dn >/dev/null 2>&1; then
    ldapadd -x -D cn=admin,dc=lab,dc=test -y /run/lab/admin-password -f /run/lab/usersync-entry.ldif
  fi'
compose -f "$lab/compose.ranger.yaml" --profile usersync up -d ranger-usersync
