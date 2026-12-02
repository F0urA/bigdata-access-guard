#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

profile=${MINIKUBE_PROFILE:-minikube}
py=${PYTHON_BIN:-python3}
rollout_timeout=${LAB_ROLLOUT_TIMEOUT:-6m}
if [ -n "${COMPOSE_CLI:-}" ]; then
    compose() { "$COMPOSE_CLI" -f lab/compose.hdfs.yaml "$@"; }
else
    compose() { docker compose -f lab/compose.hdfs.yaml "$@"; }
fi
test -r "${LAB_RANGER_READ_PASSWORD_FILE:?Укажите файл пароля scoped Ranger reader}"
: "${LAB_RANGER_READ_USER:?Укажите имя scoped Ranger reader}"
kubectl --context "$profile" -n kube-system get daemonset calico-node >/dev/null
kubectl --context "$profile" wait --for=condition=Ready "node/$profile" --timeout=90s >/dev/null

case ${1:-} in
    "")
        for service in access_service policy_guard reconciler audit; do
            image="pattern/$(printf '%s' "$service" | tr _ -):ubi148-secure"
            kerberos=0
            if [ "$service" = access_service ]; then kerberos=1; fi
            docker build --build-arg "SERVICE=$service" --build-arg "WITH_KERBEROS=$kerberos" -t "$image" .
            minikube -p "$profile" image load "$image" --overwrite=true
        done
        ;;
    --reuse-images) ;;
    *) printf 'Использование: %s [--reuse-images]\n' "$0" >&2; exit 2 ;;
esac

address=$(docker inspect --format '{{with index .NetworkSettings.Networks "ubi148-backend"}}{{.IPAddress}}{{end}}' "$profile")
if [ -z "$address" ]; then
    docker network connect --ip 172.30.148.21 ubi148-backend "$profile"
    address=172.30.148.21
fi
core=lab/state/config/core-site.xml
hdfs=lab/state/config/hdfs-site.xml
before=$(sha256sum "$core" "$hdfs")
LAB_GATEWAY_HOSTS="172.30.148.20,$address" "$py" lab/init_hdfs.py
if [ "$before" != "$(sha256sum "$core" "$hdfs")" ]; then
    compose restart namenode
fi
manifest=$("$py" lab/prepare-pattern.py)
kubectl --context "$profile" apply --server-side -f "$manifest"
kubectl --context "$profile" -n bigdata-real rollout status deployment/postgres --timeout="$rollout_timeout"
kubectl --context "$profile" -n bigdata-real exec -i deploy/postgres -- \
    psql -X -v ON_ERROR_STOP=1 -U pattern_admin -d pattern < db/05-placements.sql
kubectl --context "$profile" -n bigdata-real exec -i deploy/postgres -- \
    psql -X -v ON_ERROR_STOP=1 -U pattern_admin -d pattern < lab/seed-pap.sql
kubectl --context "$profile" -n bigdata-real exec deploy/postgres -- \
    sh /docker-entrypoint-initdb.d/06-keycloak.sh
for service in redis keycloak audit policy-guard reconciler access-service; do
    kubectl --context "$profile" -n bigdata-real rollout status "deployment/$service" --timeout="$rollout_timeout"
done

monitoring=$("$py" lab/prepare-monitoring.py)
kubectl --context "$profile" apply --server-side -f "$monitoring"
for service in prometheus grafana kube-state-metrics; do
    kubectl --context "$profile" -n monitoring-real rollout status "deployment/$service" --timeout="$rollout_timeout"
done
