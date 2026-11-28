#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
kubectl apply -f monitoring/monitoring.yaml
if ! kubectl -n monitoring get secret grafana-credentials >/dev/null 2>&1; then
  password=$(openssl rand -hex 16)
  kubectl -n monitoring create secret generic grafana-credentials --from-literal="password=$password"
fi
kubectl -n monitoring create configmap grafana-dashboards --from-file=dashboard.json=monitoring/dashboard.json --dry-run=client -o yaml | kubectl apply -f -
kubectl -n monitoring rollout restart deployment/prometheus deployment/grafana
kubectl -n monitoring rollout status deployment/prometheus --timeout=5m
kubectl -n monitoring rollout status deployment/grafana --timeout=5m
