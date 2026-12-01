#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

profile=${MINIKUBE_PROFILE:-minikube}
ranger=ubi148-ranger-ranger-1
ranger_db=ubi148-ranger-ranger-db-1
usersync=ubi148-ranger-ranger-usersync-1
nn=ubi148hdfs-namenode-1
dn=ubi148hdfs-datanode-1
kdc=ubi148hdfs-kdc-1
ldap=ubi148hdfs-ldap-1

kube() { kubectl --context "$profile" "$@"; }
pap() { kube -n bigdata-real exec deploy/postgres -- psql -XAt -U pattern_admin -d pattern "$@"; }
pvc() { kube -n bigdata-real get pvc postgres-data -o jsonpath='{.metadata.uid}'; }
state() { pap -c "SELECT count(*) FROM placements WHERE state = 'verified'"; }

before_pvc=$(pvc)
before_count=$(state)
before_keys=$(kube -n bigdata-real exec deploy/postgres -- \
    psql -XAt -U pattern_admin -d keycloak -c "SELECT id FROM realm WHERE name = 'bigdata'")
test -n "$before_keys"
printf 'До остановки: PVC=%s, verified=%s\n' "$before_pvc" "$before_count"
for container in "$profile" "$nn" "$dn" "$kdc" "$ldap" "$ranger" "$ranger_db" "$usersync"; do
    test "$(docker inspect --format '{{.State.Running}}' "$container")" = true
done
start_node_services() {
    for attempt in $(seq 1 30); do
        if docker exec "$profile" sh -ec '
            if ! grep -Fq " control-plane.minikube.internal" /etc/hosts; then
                printf "127.0.0.1 control-plane.minikube.internal\n" >> /etc/hosts
            fi
            systemctl start containerd kubelet
        '; then
            return
        fi
        sleep 2
    done
    return 1
}
restore() {
    docker start "$kdc" "$ldap" "$ranger_db" "$ranger" "$nn" "$dn" "$usersync" "$profile" >/dev/null
    start_node_services
}
trap restore EXIT
trap 'exit 1' HUP INT TERM
started=$(date +%s)
docker stop "$profile" >/dev/null
docker stop "$usersync" "$ranger" "$dn" "$nn" "$ldap" "$kdc" "$ranger_db" >/dev/null
printf 'Остановлены рабочие контейнеры и узел Minikube.\n'
docker start "$kdc" "$ldap" "$ranger_db" >/dev/null
for container in "$kdc" "$ldap"; do
    for attempt in $(seq 1 30); do
        if [ "$(docker inspect --format '{{.State.Health.Status}}' "$container")" = healthy ]; then
            break
        fi
        sleep 2
    done
    test "$(docker inspect --format '{{.State.Health.Status}}' "$container")" = healthy
done
docker start "$ranger" "$nn" "$dn" "$usersync" "$profile" >/dev/null
start_node_services
for attempt in $(seq 1 90); do
    if kube --request-timeout=3s get --raw=/readyz >/dev/null 2>&1; then
        break
    fi
    sleep 2
done
kube wait --for=condition=Ready "node/$profile" --timeout=120s
# После запуска Docker может выдать сервисам другие адреса в закрытой сети.
sh deploy.sh --reuse-images
for attempt in $(seq 1 40); do
    if after_count=$(state 2>/dev/null); then
        break
    fi
    sleep 2
done
after_keys=$(kube -n bigdata-real exec deploy/postgres -- \
    psql -XAt -U pattern_admin -d keycloak -c "SELECT id FROM realm WHERE name = 'bigdata'")
test "$before_pvc" = "$(pvc)"
test "$before_count" = "$after_count"
test "$before_keys" = "$after_keys"
printf 'После запуска: PVC=%s, verified=%s, realm сохранён, всего %s с\n' \
    "$before_pvc" "$after_count" "$(($(date +%s) - started))"
trap - EXIT HUP INT TERM
