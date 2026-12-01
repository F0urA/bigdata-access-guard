"""Формирует мониторинг защищённого профиля в отдельном namespace."""
import hashlib
import os
import secrets
from pathlib import Path

import yaml


LAB = Path(__file__).resolve().parent
MONITORING = LAB.parent / "monitoring"
NAMESPACE = "monitoring-real"


def main():
    os.umask(0o077)
    directory = LAB / "state" / "pattern"
    password_file = directory / "GRAFANA_PASSWORD"
    if not password_file.exists():
        password_file.write_text(secrets.token_hex(24), encoding="ascii")
    core = (MONITORING / "monitoring.yaml").read_text(encoding="utf-8")
    documents = list(yaml.safe_load_all(core.replace("bigdata-security", "bigdata-real")))
    for document in documents:
        kind = document["kind"]
        meta = document["metadata"]
        if kind == "Namespace":
            meta["name"] = NAMESPACE
        if meta.get("namespace") == "monitoring":
            meta["namespace"] = NAMESPACE
        if kind in {"ClusterRole", "ClusterRoleBinding"}:
            meta["name"] += "-real"
        if kind == "ClusterRoleBinding":
            document["roleRef"]["name"] += "-real"
            for subject in document["subjects"]:
                subject["namespace"] = NAMESPACE
        if kind == "ConfigMap" and meta["name"] == "prometheus-config":
            settings = yaml.safe_load(document["data"]["prometheus.yml"])
            settings["scrape_configs"].append({
                "job_name": "keycloak",
                "kubernetes_sd_configs": [{"role": "pod", "namespaces": {"names": ["bigdata-real"]}}],
                "relabel_configs": [
                    {"source_labels": ["__meta_kubernetes_pod_label_app",
                                       "__meta_kubernetes_pod_container_port_name"],
                     "action": "keep", "regex": "keycloak;management"},
                    {"source_labels": ["__meta_kubernetes_pod_phase"], "action": "keep", "regex": "Running"},
                ],
            })
            document["data"]["prometheus.yml"] = yaml.safe_dump(settings, sort_keys=False)
        if kind == "Service" and document["spec"].get("type") == "NodePort":
            document["spec"]["type"] = "ClusterIP"
            for port in document["spec"]["ports"]:
                port.pop("nodePort", None)
    documents.extend([
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "grafana-credentials", "namespace": NAMESPACE},
         "stringData": {"password": password_file.read_text(encoding="ascii")}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {
            "name": "grafana-dashboards", "namespace": NAMESPACE},
         "data": {"dashboard.json": (MONITORING / "dashboard.json").read_text(encoding="utf-8").replace(
             "bigdata-security", "bigdata-real")}},
    ])
    configs = {document["metadata"]["name"]: document["data"] for document in documents
               if document["kind"] == "ConfigMap"}
    for document in documents:
        if document["kind"] == "Deployment" and document["metadata"]["name"] in ("prometheus", "grafana"):
            document["spec"]["template"]["metadata"]["annotations"] = {
                "ubi148.local/config": hashlib.sha256(yaml.safe_dump(configs).encode()).hexdigest()}
    manifest = directory / "monitoring.yaml"
    manifest.write_text(yaml.safe_dump_all(documents, allow_unicode=True, sort_keys=False), encoding="utf-8")
    print(manifest)


if __name__ == "__main__":
    main()
