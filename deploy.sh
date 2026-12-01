#!/bin/sh
# Развёртывание паттерна и мониторинга в кластере Minikube.
# Образы собираются на хосте и загружаются в узел кластера.
set -eu
# кластер создаётся, только если Minikube ещё не запущен;
# CNI Calico нужен, чтобы применялись объекты NetworkPolicy
if ! minikube status >/dev/null 2>&1; then
    opts="--driver=docker --cpus=4 --memory=8192 --cni=calico"
    # от имени root драйвер docker запускается только с --force
    if [ "$(id -u)" -eq 0 ]; then opts="$opts --force"; fi
    minikube start $opts
fi
for s in access_service policy_guard reconciler audit emulator; do
    name=$(echo "$s" | tr _ -)
    docker build --build-arg SERVICE="$s" -t "pattern/$name:1.0" .
    minikube image load "pattern/$name:1.0"
done
# пространство имён, конфигурация, сервисы, сетевые политики
kubectl apply -k .
for s in postgres redis keycloak emulator audit policy-guard \
         reconciler access-service; do
    kubectl -n bigdata-security rollout status "deployment/$s" \
        --timeout=8m
done
# Prometheus, Grafana и kube-state-metrics (пространство monitoring)
sh monitoring/deploy.sh
