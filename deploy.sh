#!/bin/sh
# Build on the host, then load each image into the existing Minikube node.
set -eu
if ! minikube status >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ]; then
        minikube start --driver=docker --force --cpus=4 --memory=8192 --cni=calico
    else
        minikube start --driver=docker --cpus=4 --memory=8192 --cni=calico
    fi
fi
for s in access_service policy_guard reconciler audit emulator; do
    name=$(echo "$s" | tr _ -)
    docker build --build-arg SERVICE="$s" -t "pattern/$name:1.0" .
    minikube image load "pattern/$name:1.0"
done
kubectl apply -k .
for s in postgres redis keycloak emulator audit policy-guard reconciler access-service; do
    kubectl -n bigdata-security rollout status "deployment/$s" --timeout=8m
done
sh monitoring/deploy.sh
