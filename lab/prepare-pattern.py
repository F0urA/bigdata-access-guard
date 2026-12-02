"""Готовит отдельное Kubernetes-развёртывание защищённого профиля."""
import base64
import hashlib
import json
import os
import secrets
import subprocess
from pathlib import Path

import yaml


LAB = Path(__file__).resolve().parent
STATE = LAB / "state"
ROOT = LAB.parent
NAMESPACE = "bigdata-real"
APPS = ("access-service", "audit", "policy-guard", "reconciler")
AUDIT_PRODUCERS = ("access-service", "policy-guard", "reconciler")
FILES = ("postgres", "redis", "keycloak", *APPS, "networkpolicy")
STORE_IMAGES = {
    "postgres": "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
    "redis": "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe",
    "keycloak": "quay.io/keycloak/keycloak:26.0.7@sha256:4388e2379b7e870a447adbe7b80bd61f5fbf04e925832b19669fda4957f05a81",
}


def get_secret(name):
    path = STATE / "pattern" / name
    if not path.exists():
        path.write_text(secrets.token_hex(24), encoding="ascii")
    return path.read_text(encoding="ascii")


def resource(kind, name, **values):
    return {"apiVersion": "v1", "kind": kind,
            "metadata": {"name": name, "namespace": NAMESPACE}, **values}


def app_credentials(values):
    return resource("Secret", "pattern-secrets", stringData=values)


def audit_token_key(producer):
    return "AUDIT_TOKEN_" + producer.upper().replace("-", "_")


def secret_env(container, name, key):
    container["env"].append({"name": name, "valueFrom": {"secretKeyRef": {
        "name": "pattern-secrets", "key": key}}})


def keycloak_realm(values):
    realm = json.loads((ROOT / "keycloak" / "realm-bigdata.json").read_text(encoding="utf-8"))
    realm["users"] = [user for user in realm["users"] if "serviceAccountClientId" in user]
    realm["clients"][0]["secret"] = values["KEYCLOAK_CLIENT_SECRET"]
    realm["clients"].append({**realm["clients"][0], "clientId": "reconciler",
                             "description": "Read-only directory reconciliation",
                             "secret": values["RECONCILER_CLIENT_SECRET"]})
    realm["users"].append({**realm["users"][0], "username": "service-account-reconciler",
                           "serviceAccountClientId": "reconciler"})
    ldap = {
        "enabled": "true", "priority": "0", "editMode": "READ_ONLY", "importEnabled": "true",
        "vendor": "other", "connectionUrl": "ldap://ldap.lab.test:389", "authType": "none",
        "usersDn": "ou=people,dc=lab,dc=test", "usernameLDAPAttribute": "uid",
        "rdnLDAPAttribute": "uid", "uuidLDAPAttribute": "entryUUID",
        "userObjectClasses": "inetOrgPerson", "searchScope": "1", "cachePolicy": "NO_CACHE",
        "customUserSearchFilter": "(!(uid=svc-ranger))",
    }
    groups = {
        "groups.dn": "ou=groups,dc=lab,dc=test", "group.name.ldap.attribute": "cn",
        "group.object.classes": "groupOfNames", "membership.ldap.attribute": "member",
        "membership.attribute.type": "DN", "membership.user.ldap.attribute": "uid",
        "mode": "READ_ONLY", "user.roles.retrieve.strategy": "LOAD_GROUPS_BY_MEMBER_ATTRIBUTE",
        "preserve.group.inheritance": "false",
    }
    mappers = [{"name": field, "providerId": "user-attribute-ldap-mapper", "config": {
        "user.model.attribute": [field], "ldap.attribute": [attribute], "read.only": ["true"],
        "always.read.value.from.ldap": ["true"], "is.mandatory.in.ldap": [str(field == "username").lower()],
    }} for field, attribute in (("username", "uid"), ("firstName", "cn"), ("lastName", "sn"), ("email", "mail"))]
    mappers.append({"name": "groups", "providerId": "group-ldap-mapper",
                    "config": {k: [v] for k, v in groups.items()}})
    realm["components"] = {"org.keycloak.storage.UserStorageProvider": [{
        "name": "lab-ldap", "providerId": "ldap", "config": {k: [v] for k, v in ldap.items()},
        "subComponents": {"org.keycloak.storage.ldap.mappers.LDAPStorageMapper": mappers},
    }]}
    return resource("Secret", "keycloak-realm",
                    stringData={"realm-bigdata.json": json.dumps(realm, ensure_ascii=False)})


def backend_hosts():
    names = {"namenode": "ubi148hdfs-namenode-1", "datanode": "ubi148hdfs-datanode-1",
             "kdc": "ubi148hdfs-kdc-1", "ldap": "ubi148hdfs-ldap-1",
             "ranger": "ubi148-ranger-ranger-1"}
    aliases = {}
    for domain, container in names.items():
        address = subprocess.check_output([
            "docker", "inspect", "--format", '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}',
            container,
        ], text=True).strip()
        if not address.startswith("172.30.148."):
            raise RuntimeError(f"{container} не подключён к ubi148-backend")
        aliases[domain] = address
    return aliases


def update_deployment(document, aliases):
    name = document["metadata"]["name"]
    spec = document["spec"]["template"]["spec"]
    spec["automountServiceAccountToken"] = False
    container = spec["containers"][0]
    if name in APPS:
        container["image"] = "pattern/" + name + ":ubi148-secure"
        container["imagePullPolicy"] = "Never"
        image_id = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", container["image"]],
            text=True,
        ).strip()
        document["spec"]["template"]["metadata"].setdefault("annotations", {})[
            "ubi148.local/image-id"] = image_id
    if name in AUDIT_PRODUCERS:
        secret_env(container, "AUDIT_INGEST_TOKEN", audit_token_key(name))
    if name == "audit":
        for producer in AUDIT_PRODUCERS:
            key = audit_token_key(producer)
            secret_env(container, key, key)
    if name == "policy-guard" and os.environ.get("LAB_RANGER_REPAIR_PASSWORD_FILE"):
        container["env"].append({"name": "RANGER_REPAIR_USER", "value": "policy-guard-writer"})
        container["env"].append({"name": "RANGER_REPAIR_PASSWORD", "valueFrom": {"secretKeyRef": {
            "name": "ranger-repair", "key": "password"}}})
    elif name in STORE_IMAGES:
        container["image"] = STORE_IMAGES[name]
    allowed = {"access-service": {"namenode", "datanode", "kdc"}, "policy-guard": {"ranger"},
               "keycloak": {"ldap"}}
    if name in allowed:
        spec["hostAliases"] = [{"ip": aliases[host], "hostnames": [host + ".lab.test"]}
                               for host in sorted(allowed[name])]
    if name == "postgres":
        container.pop("envFrom", None)
        for key in ("POSTGRES_PASSWORD", "ACCESS_DB_PASSWORD", "GUARD_DB_PASSWORD",
                    "RECONCILER_DB_PASSWORD", "AUDIT_DB_PASSWORD", "KEYCLOAK_DB_PASSWORD"):
            container["env"].append({"name": key, "valueFrom": {"secretKeyRef": {
                "name": "pattern-secrets", "key": key}}})
    if name == "keycloak":
        for item in container["env"]:
            if item["name"] == "KC_HOSTNAME":
                item["value"] = "http://127.0.0.1:18180"
        container["args"] = ["start", "--import-realm", "--cache=local"]
        container["ports"].append({"name": "management", "containerPort": 9000})
        container["env"].extend({"name": key, "value": value} for key, value in {
            "KC_HTTP_ENABLED": "true", "KC_DB": "postgres", "KC_DB_URL_HOST": "postgres",
            "KC_DB_URL_DATABASE": "keycloak", "KC_DB_USERNAME": "keycloak",
            "KC_METRICS_ENABLED": "true",
        }.items())
        container["env"].append({"name": "KC_DB_PASSWORD", "valueFrom": {"secretKeyRef": {
            "name": "pattern-secrets", "key": "KEYCLOAK_DB_PASSWORD"}}})
        for kind, path in (("startupProbe", "started"), ("livenessProbe", "live"), ("readinessProbe", "ready")):
            container[kind] = {"httpGet": {"path": "/health/" + path, "port": 9000}, "periodSeconds": 5}
        container["startupProbe"]["failureThreshold"] = 48
    if name == "reconciler":
        container["env"] = [item for item in container["env"] if item["name"] != "RANGER_PASSWORD"]
        container["env"].append({"name": "RECONCILER_CLIENT_SECRET", "valueFrom": {"secretKeyRef": {
            "name": "pattern-secrets", "key": "RECONCILER_CLIENT_SECRET"}}})
    if name == "access-service":
        spec["securityContext"]["fsGroup"] = 10001
        spec.setdefault("volumes", []).append({"name": "hdfs-credentials", "secret": {
            "secretName": "hdfs-credentials", "defaultMode": 0o440}})
        container["volumeMounts"] = [{"name": "hdfs-credentials", "mountPath": "/run/hdfs", "readOnly": True}]


def namespaced_manifests(aliases):
    for filename in FILES:
        for document in yaml.safe_load_all((ROOT / "k8s" / (filename + ".yaml")).read_text(encoding="utf-8")):
            if document["metadata"]["name"] == "hdfs-only-from-pattern":
                continue
            document["metadata"]["namespace"] = NAMESPACE
            if document["metadata"]["name"] == "allow-prometheus":
                document["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"][
                    "kubernetes.io/metadata.name"] = "monitoring-real"
            if document["metadata"]["name"] == "allow-subjects":
                document["spec"]["ingress"][0]["ports"] = [{"port": 8000}, {"port": 8080}]
            if document["metadata"]["name"] == "default-deny-ingress":
                document["spec"]["policyTypes"].append("Egress")
            if document["metadata"]["name"] == "stores-from-services":
                document["spec"]["ingress"].append({"from": [{"podSelector": {
                    "matchLabels": {"app": "keycloak"}}}], "ports": [{"port": 5432}]})
            if document["kind"] == "Deployment":
                update_deployment(document, aliases)
            if document["kind"] == "Service" and document["spec"].get("type") == "NodePort":
                document["spec"]["type"] = "ClusterIP"
                for port in document["spec"]["ports"]:
                    port.pop("nodePort", None)
            yield document


def egress_policies(aliases):
    endpoints = {"access-service": [("namenode", 9871), ("datanode", 9865), ("kdc", 88)],
                 "policy-guard": [("ranger", 6080)], "keycloak": [("ldap", 389)]}
    peers = {"access-service": {"postgres": 5432, "redis": 6379, "keycloak": 8080, "audit": 8000},
             "policy-guard": {"postgres": 5432, "audit": 8000},
             "reconciler": {"postgres": 5432, "keycloak": 8080, "audit": 8000},
             "audit": {"postgres": 5432}, "keycloak": {"postgres": 5432}}
    dns = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                   "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
           "ports": [{"port": 53, "protocol": p} for p in ("UDP", "TCP")]}
    for name in (*APPS, "keycloak", "postgres", "redis"):
        rules = [dns]
        for target, port in peers.get(name, {}).items():
            rules.append({"to": [{"podSelector": {"matchLabels": {"app": target}}}], "ports": [{"port": port}]})
        for target, port in endpoints.get(name, ()):
            rules.append({"to": [{"ipBlock": {"cidr": aliases[target] + "/32"}}], "ports": [{"port": port}]})
        yield {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
               "metadata": {"name": "egress-" + name, "namespace": NAMESPACE},
               "spec": {"podSelector": {"matchLabels": {"app": name}}, "policyTypes": ["Egress"], "egress": rules}}


def main():
    os.umask(0o077)
    (STATE / "pattern").mkdir(exist_ok=True)
    aliases = backend_hosts()
    values = {key: get_secret(key) for key in (
        "POSTGRES_PASSWORD", "ACCESS_DB_PASSWORD", "GUARD_DB_PASSWORD", "RECONCILER_DB_PASSWORD",
        "AUDIT_DB_PASSWORD", "REDIS_PASSWORD", "KEYCLOAK_CLIENT_SECRET", "RECONCILER_CLIENT_SECRET",
        "KC_BOOTSTRAP_ADMIN_PASSWORD", "KEYCLOAK_DB_PASSWORD")}
    values["REDIS_URL"] = "redis://:" + values["REDIS_PASSWORD"] + "@redis:6379/0"
    values.update((audit_token_key(name), get_secret(audit_token_key(name))) for name in AUDIT_PRODUCERS)
    values["RANGER_PASSWORD"] = Path(os.environ["LAB_RANGER_READ_PASSWORD_FILE"]).read_text(encoding="utf-8").strip()
    config = yaml.safe_load((ROOT / "k8s" / "01-configmap.yaml").read_text(encoding="utf-8"))["data"]
    config.update(PATTERN_BACKEND="secure", TOKEN_ISSUER="http://127.0.0.1:18180/realms/bigdata",
                  HDFS_URL="https://namenode.lab.test:9871", HDFS_DATANODES="https://datanode.lab.test:9865",
                  HDFS_PRINCIPAL="gateway@LAB.TEST", HDFS_HTTP_PRINCIPAL="HTTP/namenode.lab.test@LAB.TEST",
                  HDFS_KEYTAB="/run/hdfs/gateway.keytab", HDFS_CA_FILE="/run/hdfs/ca.crt",
                  HDFS_WRITE_ROOT="/data/marts/sales/incoming", HDFS_TRUSTED_ADMIN="hdfs",
                  KRB5_CONFIG="/run/hdfs/krb5.conf", RANGER_SERVICE="ubi148-hdfs",
                  RANGER_URL="http://ranger.lab.test:6080", RANGER_USER=os.environ["LAB_RANGER_READ_USER"],
                  RECONCILE_PERIOD="30")
    for key in ("GUARD_URL", "HDFS_PROXY_USER"):
        config.pop(key, None)
    credentials = {path.name: base64.b64encode(path.read_bytes()).decode() for path in (
        STATE / "gateway" / "gateway.keytab", STATE / "gateway" / "ca.crt", LAB / "krb5.conf")}
    postgres = {path.name: path.read_text(encoding="utf-8") for path in sorted((ROOT / "db").iterdir()) if path.is_file()}
    postgres["04-lab-files.sql"] = (LAB / "seed-pap.sql").read_text(encoding="utf-8")
    postgres["06-keycloak.sh"] = (LAB / "init-keycloak-db.sh").read_text(encoding="utf-8")
    resources = list(namespaced_manifests(aliases))
    config_revision = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
    for document in resources:
        if document["kind"] == "Deployment" and document["metadata"]["name"] in APPS:
            document["spec"]["template"]["metadata"]["annotations"]["ubi148.local/config"] = config_revision
    documents = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE}},
                 resource("ConfigMap", "pattern-config", data=config), resource("ConfigMap", "postgres-init", data=postgres),
                 app_credentials(values), keycloak_realm(values), resource("Secret", "hdfs-credentials", data=credentials),
                 *resources, *egress_policies(aliases)]
    if repair_password := os.environ.get("LAB_RANGER_REPAIR_PASSWORD_FILE"):
        documents.append(resource("Secret", "ranger-repair", stringData={
            "password": Path(repair_password).read_text(encoding="utf-8").strip()}))
    documents.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "keycloak-management-from-prometheus", "namespace": NAMESPACE},
        "spec": {"podSelector": {"matchLabels": {"app": "keycloak"}}, "policyTypes": ["Ingress"],
                 "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {
                     "kubernetes.io/metadata.name": "monitoring-real"}},
                     "podSelector": {"matchLabels": {"app": "prometheus"}}}],
                     "ports": [{"port": 9000}]}]}})
    path = STATE / "pattern" / "k8s.yaml"
    path.write_text(yaml.safe_dump_all(documents, allow_unicode=True, sort_keys=False), encoding="utf-8")
    print(path)


if __name__ == "__main__":
    main()
