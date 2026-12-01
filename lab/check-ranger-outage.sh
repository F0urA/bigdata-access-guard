#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ -n "${COMPOSE_CLI:-}" ]; then
    compose() { "$COMPOSE_CLI" "$@"; }
else
    compose() { docker compose "$@"; }
fi

ranger() { compose -f compose.ranger.yaml "$@"; }
probe() {
    compose -f compose.hdfs.yaml --profile acceptance run --interactive=false -T \
      --rm --no-deps webhdfs-check python3 /lab/check_webhdfs.py "$@"
}
probe --policy-denied
test -n "$(ranger ps --status running -q ranger)"
restore() { ranger start ranger; }
trap restore EXIT
ranger stop ranger
test -z "$(ranger ps --status running -q ranger)"
printf 'Ranger Admin остановлен\n'
probe
probe --policy-denied
restore
trap - EXIT
for attempt in $(seq 1 12); do
    if ranger exec -T ranger python3 /lab/ranger-check.py 2>/dev/null; then
        exit 0
    fi
    sleep 5
done
printf 'Ranger Admin запущен, API не подтвердил готовность за отведённое время\n' >&2
exit 1
