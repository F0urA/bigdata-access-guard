#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

profile=${MINIKUBE_PROFILE:-minikube}
py=${PYTHON_BIN:-python3}
if [ -n "${COMPOSE_CLI:-}" ]; then
    compose() { "$COMPOSE_CLI" -f lab/compose.hdfs.yaml "$@"; }
else
    compose() { docker compose -f lab/compose.hdfs.yaml "$@"; }
fi
test -r "${LAB_RANGER_READ_PASSWORD_FILE:?Укажите файл пароля scoped Ranger reader}"
: "${LAB_RANGER_READ_USER:?Укажите имя scoped Ranger reader}"
kubectl --context "$profile" -n kube-system get daemonset calico-node >/dev/null
minikube -p "$profile" status >/dev/null

for service in access_service policy_guard reconciler audit; do
    image="pattern/$(printf '%s' "$service" | tr _ -):ubi148-secure"
    kerberos=0
    if [ "$service" = access_service ]; then kerberos=1; fi
    docker build --build-arg "SERVICE=$service" --build-arg "WITH_KERBEROS=$kerberos" -t "$image" .
    minikube -p "$profile" image load "$image" --overwrite=true
done

address=$(docker inspect --format '{{with index .NetworkSettings.Networks "ubi148-backend"}}{{.IPAddress}}{{end}}' "$profile")
if [ -z "$address" ]; then
    docker network connect --ip 172.30.148.21 ubi148-backend "$profile"
    address=172.30.148.21
fi
LAB_GATEWAY_HOSTS="172.30.148.20,$address" "$py" lab/init_hdfs.py
compose restart namenode
manifest=$("$py" lab/prepare-pattern.py)
kubectl --context "$profile" apply --server-side -f "$manifest"
for service in postgres redis keycloak audit policy-guard reconciler access-service; do
    kubectl --context "$profile" -n bigdata-real rollout status "deployment/$service" --timeout=6m
done

monitoring=$("$py" lab/prepare-monitoring.py)
kubectl --context "$profile" apply --server-side -f "$monitoring"
for service in prometheus grafana kube-state-metrics; do
    kubectl --context "$profile" -n monitoring-real rollout status "deployment/$service" --timeout=6m
done
