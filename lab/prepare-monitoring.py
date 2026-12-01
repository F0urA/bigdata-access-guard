"""Формирует мониторинг защищённого профиля в отдельном namespace."""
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
    manifest = directory / "monitoring.yaml"
    manifest.write_text(yaml.safe_dump_all(documents, allow_unicode=True, sort_keys=False), encoding="utf-8")
    print(manifest)


if __name__ == "__main__":
    main()
