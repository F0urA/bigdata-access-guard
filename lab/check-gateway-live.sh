#!/bin/sh
set -eu
cd "$(dirname "$0")"
py=${PYTHON_BIN:-python3}
if [ -n "${COMPOSE_CLI:-}" ]; then
    docker_compose() { "$COMPOSE_CLI" "$@"; }
else
    docker_compose() { docker compose "$@"; }
fi
compose() { docker_compose -f compose.gateway-check.yaml "$@"; }
ranger() { docker_compose -f compose.ranger.yaml "$@"; }
pap() { compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U pattern_admin -d pattern "$@"; }

probe() {
    compose --profile acceptance run --interactive=false -T --rm --no-deps \
      -e "LAB_EXPECT_GATEWAY_STATUS=$1" check
}

restore_pap() {
    pap -v "baseline=$baseline" <<'SQL'
BEGIN;
UPDATE matrix_versions SET active = false WHERE active AND version <> :baseline;
UPDATE matrix_versions SET active = true WHERE version = :baseline;
COMMIT;
SQL
}
"$py" prepare-gateway-check.py
compose config --quiet
trap 'compose stop' EXIT
compose up -d --force-recreate keycloak
compose up -d --wait --wait-timeout 120 postgres redis audit keycloak access-service
ok=0
for attempt in $(seq 1 12); do
    if probe 200; then ok=1; break; fi
    sleep 5
done
test "$ok" = 1

baseline=$(pap -Atc 'SELECT version FROM matrix_versions WHERE active')
test -n "$(ranger ps --status running -q ranger)"
trap 'restore_pap || true; ranger start ranger || true; compose stop' EXIT
ranger stop ranger
test -z "$(ranger ps --status running -q ranger)"
probe 200
pap -v "baseline=$baseline" <<'SQL'
BEGIN;
CREATE TEMP TABLE trial_version AS SELECT max(version) + 1 AS version FROM matrix_versions;
INSERT INTO matrix_versions (version, approved_by)
    SELECT version, 'ubi148 gateway acceptance' FROM trial_version;
INSERT INTO access_matrix (version, group_name, category, action)
    SELECT v.version, m.group_name, m.category, m.action FROM access_matrix m CROSS JOIN trial_version v
    WHERE m.version = :baseline AND (m.group_name, m.category, m.action) <> ('analysts', 'anon', 'read');
INSERT INTO subjects (version, login, state)
    SELECT v.version, s.login, s.state FROM subjects s CROSS JOIN trial_version v WHERE s.version = :baseline;
INSERT INTO subject_groups (version, login, group_name)
    SELECT v.version, s.login, s.group_name FROM subject_groups s CROSS JOIN trial_version v WHERE s.version = :baseline;
UPDATE matrix_versions SET active = false WHERE version = :baseline;
UPDATE matrix_versions SET active = true WHERE version IN (SELECT version FROM trial_version);
COMMIT;
SQL
sleep 3
probe 403
printf 'Отзыв из временной матрицы подтверждён при остановленном Ranger Admin\n'
restore_pap
ranger start ranger
trap 'compose stop' EXIT
sleep 3
probe 200

compose stop redis
probe 503
compose start redis
probe 200

compose stop postgres
probe 503
sleep 12
compose --profile acceptance run --interactive=false -T --rm --no-deps check python3 -c '
import httpx
status = httpx.get("http://access-service:8000/health/ready", timeout=8, trust_env=False).status_code
print("Readiness after PAP snapshot expired: HTTP", status)
assert status == 503'
compose start postgres
ok=0
for attempt in $(seq 1 12); do
    if probe 200; then ok=1; break; fi
    sleep 5
done
test "$ok" = 1
