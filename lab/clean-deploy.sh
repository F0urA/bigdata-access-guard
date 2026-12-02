#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

[ "$(id -u)" -eq 0 ] || { printf '%s\n' 'Запустите от администратора чистой Debian 13 VM.' >&2; exit 2; }
[ "$(uname -m)" = x86_64 ] || { printf '%s\n' 'Сценарий рассчитан на Debian amd64.' >&2; exit 2; }
grep -qx 'VERSION_ID="13"' /etc/os-release
mode=${1:-}
case "$mode" in
    '') test ! -e lab/state ;;
    --resume|--verify) test -f lab/state/.ubi148-clean-deploy ;;
    *) exit 2 ;;
esac
umask 077
export DEBIAN_FRONTEND=noninteractive
export COMPOSE_CLI=docker-compose
export MINIKUBE_PROFILE=minikube
export PYTHON_BIN="$(pwd)/lab/state/venv/bin/python"
tool_dir=lab/state/tooling
export PATH="$(pwd)/$tool_dir:$PATH"

retry() {
    remaining=$1
    shift
    until "$@"; do
        remaining=$((remaining - 1))
        [ "$remaining" -gt 0 ] || return 1
        sleep 5
    done
}

ranger() {
    "$COMPOSE_CLI" -f lab/compose.ranger.yaml exec -T ranger python3 /lab/ranger-check.py "$@"
}

if [ "$mode" != --verify ]; then
    apt-get update
    apt-get install -y --no-install-recommends \
        ca-certificates curl docker-cli docker.io docker-compose git iptables openssl python3-venv
    systemctl enable --now docker
    if [ "$#" -eq 0 ]; then
        if docker network inspect ubi148-backend >/dev/null 2>&1 ||
            [ -d /root/.minikube/profiles/minikube ]; then
            printf '%s\n' 'На хосте уже есть контур с такими именами.' >&2
            exit 2
        fi
        mkdir -p lab/state
        touch lab/state/.ubi148-clean-deploy
    fi
    python3 -m venv lab/state/venv
    "$PYTHON_BIN" -m pip install -r requirements-dev.txt

    mkdir -p "$tool_dir"
    curl -fSsL --retry 3 https://github.com/kubernetes/minikube/releases/download/v1.39.0/minikube-linux-amd64 \
        -o "$tool_dir/minikube"
    printf '%s  %s\n' b738496da01be06bbaf80c688f57ce25acd3849fbb518155f3a88e03ef555aa4 \
        "$tool_dir/minikube" | sha256sum -c
    curl -fSsL --retry 3 https://dl.k8s.io/release/v1.32.10/bin/linux/amd64/kubectl -o "$tool_dir/kubectl"
    printf '%s  %s\n' 6e14ef4e509e9f3d1dfc2815643f832f853d2d9f6622d4a0f83f77c7e4014b57 \
        "$tool_dir/kubectl" | sha256sum -c
    chmod 0755 "$tool_dir/minikube" "$tool_dir/kubectl"
    docker --version
    "$COMPOSE_CLI" version
    minikube version
    kubectl version --client

    sh lab/up-hdfs.sh
    retry 24 env LAB_LARGE=1 sh lab/seed-hdfs.sh
    sh lab/fetch-ranger.sh --runtime
    sh lab/up-ranger.sh
    retry 60 ranger --provision
    sh lab/up-usersync.sh
    retry 60 ranger --directory
    ranger --permit-read-fixtures
    ranger --permit-placement
    python3 lab/install_hdfs_plugin.py lab/state/ranger-artifacts/ranger-2.7.0-hdfs-plugin.tar.gz
    "$COMPOSE_CLI" -f lab/compose.hdfs.yaml restart namenode
    retry 20 python3 lab/provision-policy-reader.py --repair
    export LAB_RANGER_READ_USER=policy-reader
    export LAB_RANGER_READ_PASSWORD_FILE=lab/state/ranger/policy-reader-password
    export LAB_RANGER_REPAIR_PASSWORD_FILE=lab/state/ranger/policy-guard-writer-password

    if ! kubectl --context minikube --request-timeout=5s get --raw=/readyz >/dev/null 2>&1; then
        minikube start --force --driver=docker --container-runtime=containerd --cni=calico \
            --kubernetes-version=v1.32.10 --cpus=4 --memory=5632
    fi
    LAB_ROLLOUT_TIMEOUT=15m sh deploy.sh
    "$COMPOSE_CLI" -f lab/compose.hdfs.yaml --profile acceptance build webhdfs-check
fi

report=lab/state/clean-acceptance
mkdir -p "$report"
forward() { kubectl --context minikube -n "$1" port-forward --address 127.0.0.1 "svc/$2" "$3"; }
forward bigdata-real keycloak 18180:8080 >"$report/keycloak-forward.log" 2>&1 &
keycloak_pid=$!
forward bigdata-real access-service 18080:8000 >"$report/gateway-forward.log" 2>&1 &
gateway_pid=$!
forward monitoring-real prometheus 19090:9090 >"$report/prometheus-forward.log" 2>&1 &
prometheus_pid=$!
forward bigdata-real postgres 15432:5432 >"$report/postgres-forward.log" 2>&1 &
postgres_pid=$!
trap 'kill "$keycloak_pid" "$gateway_pid" "$prometheus_pid" "$postgres_pid" 2>/dev/null || true' EXIT
retry 20 curl -fsS -o /dev/null http://127.0.0.1:18180/realms/bigdata/.well-known/openid-configuration
retry 20 curl -fsS -o /dev/null http://127.0.0.1:18080/health/ready
retry 20 curl -fsS -o /dev/null http://127.0.0.1:19090/-/ready

test_dsn="postgresql://policy_guard:$(cat lab/state/pattern/GUARD_DB_PASSWORD)@127.0.0.1:15432/pattern"
TEST_GUARD_DATABASE_URL="$test_dsn" "$PYTHON_BIN" -m pytest -q tests
"$PYTHON_BIN" lab/check_gateway.py
LAB_UPLOAD_MIB=320 "$PYTHON_BIN" lab/check_placement.py
"$PYTHON_BIN" -u -m lab.check_policy_guard
"$PYTHON_BIN" -u -m lab.check_reconciler
"$PYTHON_BIN" lab/check_k8s_failures.py
curl -fsS http://127.0.0.1:19090/api/v1/targets >"$report/prometheus-targets.json"
"$PYTHON_BIN" - "$report/prometheus-targets.json" <<'PY'
import json
import sys
from pathlib import Path

targets = json.loads(Path(sys.argv[1]).read_text())["data"]["activeTargets"]
assert len(targets) == 9 and all(item["health"] == "up" for item in targets)
print(f"Prometheus: {len(targets)} up")
PY
kubectl -n bigdata-real get deployments
kubectl -n monitoring-real get deployments
printf '%s\n' 'PASS clean deployment'
