"""Извлекает параметры только для временной интеграционной проверки PEP."""
import os
from pathlib import Path

import yaml


STATE = Path(__file__).resolve().parent / "state"


def main():
    os.umask(0o077)
    source = STATE / "pattern" / "k8s.yaml"
    objects = {row["metadata"]["name"]: row for row in yaml.safe_load_all(source.read_text(encoding="utf-8"))
               if row["kind"] in {"ConfigMap", "Secret"}}
    secrets = objects["pattern-secrets"]["stringData"]
    target = STATE / "gateway-check"
    target.mkdir(exist_ok=True)
    initdb = target / "initdb"
    initdb.mkdir(exist_ok=True)
    initdb.chmod(0o755)
    for name, value in objects["postgres-init"]["data"].items():
        path = initdb / name
        path.write_text(value, encoding="utf-8")
        path.chmod(0o644)
    realm = target / "realm-bigdata.json"
    realm.write_text(objects["keycloak-realm"]["stringData"]["realm-bigdata.json"], encoding="utf-8")
    os.chown(realm, 1000, 0)
    realm.chmod(0o400)
    config = objects["pattern-config"]["data"]
    db = {"DB_HOST": "postgres"}
    values = {
        "postgres": {**{k: secrets[k] for k in (
            "POSTGRES_PASSWORD", "ACCESS_DB_PASSWORD", "GUARD_DB_PASSWORD", "RECONCILER_DB_PASSWORD",
            "AUDIT_DB_PASSWORD", "KEYCLOAK_DB_PASSWORD")}, "POSTGRES_USER": "pattern_admin", "POSTGRES_DB": "pattern"},
        "redis": {"REDIS_PASSWORD": secrets["REDIS_PASSWORD"]},
        "audit": {**db, "DB_USER": "audit", "DB_PASSWORD": secrets["AUDIT_DB_PASSWORD"],
                  **{key: value for key, value in secrets.items() if key.startswith("AUDIT_TOKEN_")}},
        "access-service": {**db, "DB_USER": "access_service", "DB_PASSWORD": secrets["ACCESS_DB_PASSWORD"],
                           "AUDIT_INGEST_TOKEN": secrets["AUDIT_TOKEN_ACCESS_SERVICE"],
                           "REDIS_URL": secrets["REDIS_URL"], "KEYCLOAK_CLIENT_SECRET": secrets["KEYCLOAK_CLIENT_SECRET"],
                           **{key: config[key] for key in (
                               "HDFS_URL", "HDFS_DATANODES", "HDFS_PRINCIPAL", "HDFS_HTTP_PRINCIPAL",
                               "HDFS_KEYTAB", "HDFS_CA_FILE", "TOKEN_AUDIENCE", "KEYCLOAK_URL", "AUDIT_URL")},
                           "TOKEN_ISSUER": "http://keycloak:8080/realms/bigdata", "PATTERN_BACKEND": "secure",
                           "SNAPSHOT_MAX_AGE": "10", "SNAPSHOT_REFRESH": "2"},
    }
    for name, env in values.items():
        (target / (name + ".env")).write_text("".join(f"{key}={value}\n" for key, value in env.items()), encoding="ascii")


if __name__ == "__main__":
    main()
