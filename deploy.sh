#!/bin/sh
# Развёртывание паттерна в локальном кластере Minikube на ВМ.
set -e
# CNI Calico нужен, чтобы объекты NetworkPolicy применялись
minikube start --cpus 4 --memory 8g --cni calico
# образы собираются сразу в Docker-демоне узла кластера
eval "$(minikube docker-env)"
for s in access_service policy_guard reconciler audit emulator; do
    name=$(echo "$s" | tr _ -)
    docker build --build-arg SERVICE="$s" -t "pattern/$name:1.0" .
done
# пространство имён, конфигурация, сервисы, сетевые политики
kubectl apply -k .
kubectl -n bigdata-security rollout status deployment/access-service
kubectl -n bigdata-security get pods,services
