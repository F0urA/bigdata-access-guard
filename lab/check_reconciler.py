"""С2 с временным субъектом LDAP/Kerberos в административном контуре."""
from contextlib import ExitStack
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

import httpx

from lab.confirm_guard_hdfs import command, psql

BASE = "dc=lab,dc=test"
GROUP = "cn=analysts,ou=groups," + BASE
TARGET = "/data/marts/sales/report.txt"
LDAP = "ubi148hdfs-ldap-1"
KDC = "ubi148hdfs-kdc-1"
NN = "ubi148hdfs-namenode-1"
USERSYNC = "ubi148-ranger-ranger-usersync-1"


def ldap(operation, *, data=None, args=()):
    return command("docker", "exec", "-i", LDAP, operation, "-x",
                   "-D", f"cn=admin,{BASE}", "-y", "/run/lab/admin-password",
                   *args, stdin=data)


def membership(dn, operation):
    return ldap("ldapmodify", data=f"dn: {GROUP}\nchangetype: modify\n{operation}: member\nmember: {dn}\n")


def active():
    return int(psql("SELECT version FROM matrix_versions WHERE active;"))


def reference(previous, login, state):
    psql("""
        BEGIN;
        LOCK TABLE matrix_versions IN SHARE ROW EXCLUSIVE MODE;
        SELECT 1 / count(*) FROM matrix_versions WHERE active AND version = :'previous'::int;
        CREATE TEMP TABLE trial AS SELECT max(version) + 1 AS version FROM matrix_versions;
        INSERT INTO matrix_versions(version, approved_by) SELECT version, 'ubi148 C2' FROM trial;
        INSERT INTO access_matrix
            SELECT t.version, m.group_name, m.category, m.action FROM access_matrix m CROSS JOIN trial t
            WHERE m.version = :'previous'::int;
        INSERT INTO subjects
            SELECT t.version, s.login, s.state FROM subjects s CROSS JOIN trial t
            WHERE s.version = :'previous'::int AND s.login <> :'login';
        INSERT INTO subjects SELECT version, :'login', :'state' FROM trial;
        INSERT INTO subject_groups
            SELECT t.version, g.login, g.group_name FROM subject_groups g CROSS JOIN trial t
            WHERE g.version = :'previous'::int AND g.login <> :'login';
        INSERT INTO subject_groups SELECT version, :'login', 'analysts' FROM trial WHERE :'state' = 'active';
        UPDATE matrix_versions SET active = false WHERE version = :'previous'::int;
        UPDATE matrix_versions SET active = true WHERE version IN (SELECT version FROM trial);
        COMMIT;
    """, previous=previous, login=login, state=state)
    return active()


def restore(original, trial):
    psql("""
        BEGIN;
        LOCK TABLE matrix_versions IN SHARE ROW EXCLUSIVE MODE;
        SELECT 1 / count(*) FROM matrix_versions WHERE active AND version = :'trial'::int;
        UPDATE matrix_versions SET active = false WHERE version = :'trial'::int;
        UPDATE matrix_versions SET active = true WHERE version = :'original'::int;
        COMMIT;
    """, original=original, trial=trial)


def hdfs_script(script, *args):
    return subprocess.run(
        ["docker", "exec", "-i", NN, "sh", "-s", "--", *args],
        input='export PATH="${HADOOP_HOME:-/opt/hadoop}/bin:$PATH"\n'
              'export KRB5CCNAME="FILE:/tmp/ubi148-c2-$$"\ntrap kdestroy EXIT\n' + script,
        text=True, capture_output=True, timeout=30, check=False)


def mapped(login):
    result = hdfs_script(
        'set -e\nkinit -kt /lab/keys/nn.keytab hdfs/namenode.lab.test@LAB.TEST\n'
        'hdfs groups "$1"\n', login)
    result.check_returncode()
    return result.stdout.strip()


def native(login, key):
    result = hdfs_script(
        'set -e\nkinit -kt "$1" "$2"\nhdfs dfs -test -r "$3"\n', key, login + "@LAB.TEST", TARGET)
    if result.returncode not in {0, 1} or "kinit:" in result.stderr:
        raise RuntimeError(f"проверка HDFS прервана, rc={result.returncode}")
    return result.returncode


def wait(label, observe, expected, limit=120):
    start = time.monotonic()
    while True:
        actual = observe()
        if actual == expected:
            print(f"{label} = {actual}, elapsed_s={time.monotonic()-start:.3f}", flush=True)
            return
        if time.monotonic() - start > limit:
            raise TimeoutError(f"{label}: ожидалось {expected}, получено {actual}")
        time.sleep(2)


def last_sync():
    return command("docker", "exec", USERSYNC, "sh", "-c",
                   "grep -Eh 'End: (update|initial load of) user/group from source==>sink' "
                   "/var/log/ranger/usersync/usersync-*.log | tail -1")


def scenario(client, login, password, dn, key, trial):
    issuer = os.getenv("LAB_TOKEN_ISSUER", "http://127.0.0.1:18180/realms/bigdata")
    gateway = os.getenv("LAB_GATEWAY_URL", "http://127.0.0.1:18080") + "/webhdfs/v1" + TARGET
    prometheus = os.getenv("LAB_PROMETHEUS_URL", "http://127.0.0.1:19090")
    token = client.post(issuer + "/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "hdfs-cli", "username": login, "password": password,
    })
    print(f"Keycloak token HTTP {token.status_code}", flush=True)
    token.raise_for_status()
    headers = {"Authorization": "Bearer " + token.json()["access_token"]}

    def pep():
        response = client.get(gateway, params={"op": "OPEN"}, headers=headers)
        return response.status_code

    allowed = f"{login} : analysts"
    wait("Исходное членство Hadoop", lambda: mapped(login), allowed)
    wait("Исходный HDFS test -r", lambda: native(login, key), 0)
    wait("Исходный OPEN через шлюз", pep, 200)
    membership(dn, "delete")
    trial.append(reference(trial[-1], login, "blocked"))
    wait("Отзыв членства Hadoop", lambda: mapped(login), f"{login} :")
    wait("HDFS после удаления LDAP-членства", lambda: native(login, key), 1)
    audit_start = psql("SELECT coalesce(max(id), 0) FROM audit_events;")
    restored = time.monotonic()
    membership(dn, "add")
    wait("Ошибочно восстановленное членство Hadoop", lambda: mapped(login), allowed)
    wait("HDFS test -r при избыточном членстве", lambda: native(login, key), 0)
    wait("Шлюз после восстановления LDAP-членства", pep, 403)

    def inactive():
        return bool(psql("""
            SELECT ts, kind, result, subject, reason FROM audit_events
            WHERE source='reconciler' AND subject=:'login' AND kind='inactive_member'
              AND object='analysts' AND id > :'audit_start'::bigint
            ORDER BY id DESC LIMIT 1;
        """, login=login, audit_start=audit_start))

    wait("Reconciler зарегистрировал восстановленное членство", inactive, True)

    def metric():
        result = client.get(prometheus + "/api/v1/query", params={
            "query": "max(reconcile_discrepancies)"}).raise_for_status().json()["data"]["result"]
        return bool(result and float(result[0]["value"][1]) >= 1)

    wait("Prometheus reconcile_discrepancies >= 1", metric, True)
    print(f"Обнаружение после восстановления elapsed_s={time.monotonic()-restored:.3f}", flush=True)

    membership(dn, "delete")
    wait("Администратор удалил членство из LDAP", lambda: mapped(login), f"{login} :")
    wait("HDFS после исправления LDAP", lambda: native(login, key), 1)
    wait("Шлюз после исправления LDAP", pep, 403)
    previous_sync = last_sync()
    command("docker", "restart", USERSYNC)
    wait("Завершён очередной цикл UserSync",
         lambda: bool((current := last_sync()) and current != previous_sync), True)
    print(last_sync(), flush=True)
    wait("Членство Hadoop после UserSync", lambda: mapped(login), f"{login} :")
    wait("HDFS test -r после синхронизации", lambda: native(login, key), 1)
    print(psql("""
        SELECT ts, kind, result, subject, reason FROM audit_events
        WHERE subject=:'login' AND kind IN ('inactive_account', 'inactive_member', 'access_decision') ORDER BY id;
    """, login=login), flush=True)


def main():
    login = "c2-" + secrets.token_hex(4)
    dn = f"uid={login},ou=people,{BASE}"
    password = secrets.token_urlsafe(24)
    principal = login + "@LAB.TEST"
    key = f"/tmp/{login}.keytab"
    original = active()
    trial = []
    print(f"С2 subject={login} baseline={original}", flush=True)

    def remove_account():
        subprocess.run(["docker", "exec", "-i", LDAP, "ldapmodify", "-x",
                        "-D", f"cn=admin,{BASE}", "-y", "/run/lab/admin-password"],
                       input=f"dn: {GROUP}\nchangetype: modify\ndelete: member\nmember: {dn}\n",
                       text=True, capture_output=True, timeout=15)
        ldap("ldapdelete", args=(dn,))

    def restore_reference():
        if trial:
            restore(original, trial[-1])

    with ExitStack() as cleanup:
        cleanup.callback(restore_reference)
        command("docker", "exec", KDC, "kadmin.local", "-q", f"add_principal -randkey {principal}")
        cleanup.callback(command, "docker", "exec", KDC, "kadmin.local", "-q",
                         f"delete_principal -force {principal}")
        cleanup.callback(command, "docker", "exec", KDC, "rm", "-f", key)
        cleanup.callback(command, "docker", "exec", "-u", "root", NN, "rm", "-f", key)
        command("docker", "exec", KDC, "kadmin.local", "-q", f"ktadd -norandkey -k {key} {principal}")
        with tempfile.TemporaryDirectory() as directory:
            copy = str(Path(directory) / "subject.keytab")
            command("docker", "cp", f"{KDC}:{key}", copy)
            command("docker", "cp", copy, f"{NN}:{key}")
        command("docker", "exec", "-u", "root", NN, "chown", "1000:1000", key)
        ldap("ldapadd", data=f"dn: {dn}\nobjectClass: inetOrgPerson\nuid: {login}\n"
             f"cn: UBI148 C2\nsn: Test\nmail: {login}@lab.test\nuserPassword: {password}\n")
        cleanup.callback(remove_account)
        membership(dn, "add")
        trial.append(reference(original, login, "active"))
        with httpx.Client(timeout=12, trust_env=False) as client:
            scenario(client, login, password, dn, key, trial)
    print("PASS C2 (блокировка шлюзом и сверка, отзыв администратором)", flush=True)


if __name__ == "__main__":
    main()
