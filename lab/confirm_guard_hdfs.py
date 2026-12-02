"""Подтверждение карантина Policy Guard из доверенного контура Debian."""
import argparse
import asyncio
import json
import os
import re
import subprocess
from pathlib import Path
from time import perf_counter

import httpx

from common.ranger import RangerAdmin
from policy_guard.app.inspection import (
    CORRECTION_PREFIX,
    compiled_policies,
    correction_name,
    correction_policy,
    literal_path,
    matches_correction,
    potential_excess,
)

SERVICE = "ubi148-hdfs"
NAMESPACE = "bigdata-real"
ROOT = "/data/marts/sales/incoming"
GROUPS = {"petrov": "analysts", "sidorova": "pdn_operators"}
HDFS_COMPOSE = "lab/compose.hdfs.yaml"
PLUGIN_LOG = re.compile(r"RangerBasePlugin.*Switched policy engine to \[(\d+)\]")


def command(*args, stdin=None):
    return subprocess.check_output(args, input=stdin, text=True, timeout=180, stderr=None).strip()


def compose(*args):
    cmd = [os.environ["COMPOSE_CLI"]] if os.environ.get("COMPOSE_CLI") else ["docker", "compose"]
    return command(*cmd, "-f", HDFS_COMPOSE, *args)


def psql(sql, **variables):
    args = [arg for key, value in variables.items() for arg in ("-v", f"{key}={value}")]
    return command("kubectl", "-n", NAMESPACE, "exec", "-i", "deploy/postgres", "--",
                   "psql", "-XAt", "-U", "pattern_admin", "-d", "pattern",
                   "-v", "ON_ERROR_STOP=1", *args, stdin=sql)


def current_reference(path):
    raw = psql("""
        SELECT json_build_object('matrix', m.version, 'category', p.category, 'groups',
               ARRAY(SELECT group_name FROM access_matrix
                     WHERE version = m.version AND category = p.category AND action = 'read'))
        FROM placements p CROSS JOIN matrix_versions m
        WHERE m.active AND p.path = :'path' AND p.materialized AND p.state = 'quarantined';
    """, path=path)
    if not raw:
        raise ValueError(f"{path} отсутствует среди материальных объектов в карантине")
    result = json.loads(raw)
    if not result["groups"] or set(result["groups"]) - set(GROUPS.values()):
        raise ValueError("для эталона отсутствуют контрольные субъекты HDFS")
    return result


def plugin_snapshot():
    container = compose("ps", "-q", "namenode")
    started = command("docker", "inspect", "-f", "{{.State.StartedAt}}", container)
    logs = subprocess.run(["docker", "logs", "--since", started, container],
                          capture_output=True, text=True, timeout=30, check=True)
    matches = [line for line in (logs.stdout + "\n" + logs.stderr).splitlines()
               if PLUGIN_LOG.search(line)]
    if not matches:
        raise ValueError("журнал текущего NameNode не подтвердил переключение Ranger policy engine")
    version = int(PLUGIN_LOG.search(matches[-1])[1])
    cache = json.loads(command("docker", "exec", container, "cat",
                               f"/lab/data/ranger-cache/hdfs_{SERVICE}.json"))
    if cache["serviceName"] != SERVICE or cache["policyVersion"] != version:
        raise ValueError("кэш и версия Ranger policy engine расходятся")
    print(matches[-1], flush=True)
    return (container, started, version), cache.get("policies", [])


def check_groups():
    args = "export PATH=${HADOOP_HOME:-/opt/hadoop}/bin:$PATH; " + (
        'export KRB5CCNAME=FILE:/tmp/guard-groups-$$; trap kdestroy EXIT; '
        'kinit -kt /lab/keys/nn.keytab hdfs/namenode.lab.test@LAB.TEST && hdfs groups petrov sidorova')
    output = compose("exec", "-T", "namenode", "sh", "-ec", args)
    for login, group in GROUPS.items():
        if f"{login} : {group}" not in output.splitlines():
            raise ValueError(f"Hadoop Group Mapping расходится для {login}")
    print(output, flush=True)


async def confirm(ranger, path):
    start = perf_counter()
    if not literal_path(path) or not (path == ROOT or path.startswith(ROOT + "/")):
        raise ValueError("ожидается точный путь в области размещения")

    ref = current_reference(path)
    revision, policies = await ranger.hdfs_snapshot()
    expected = correction_policy(SERVICE, path, set(ref["groups"]), "hdfs")
    managed = {policy["name"]: policy for policy in policies if policy["name"].startswith(CORRECTION_PREFIX)}
    base = list(compiled_policies(policy for policy in policies if policy["name"] not in managed))
    native = managed.get(correction_name(path))
    state, cached = plugin_snapshot()
    if state[2] != revision:
        raise ValueError(f"NameNode применил {state[2]}, Ranger Admin сообщает {revision}")
    if native:
        in_cache = next((p for p in cached if p["id"] == native["id"]), {})
        if (native["version"] != in_cache.get("version") or not matches_correction(native, expected)
                or not matches_correction(in_cache, expected)):
            raise ValueError("точное исправление отсутствует в применённой политике")
        print(f"Ranger id={native['id']} policy_version={native['version']} service_version={revision}")
    elif potential_excess(path, ref["category"], {ref["category"]: ref["groups"]}, base, "hdfs"):
        raise ValueError("в снимке Ranger сохранено потенциальное расширение")

    for login, group in GROUPS.items():
        result = compose("--profile", "acceptance", "run", "--interactive=false", "-T", "--rm",
                         "--no-deps", "webhdfs-check", "python3", "/lab/check_webhdfs.py",
                         "--check-access", path, login)
        print(f"CHECKACCESS {path} {login} {result}", flush=True)
        allowed = group in ref["groups"]
        if (allowed and result != "HTTP 200") or (not allowed and not result.startswith("HTTP 403 ")):
            raise ValueError(f"решение HDFS расходится с эталоном для {login}")
    checked_state, _ = plugin_snapshot()
    checked_revision, _ = await ranger.hdfs_snapshot()
    if state != checked_state or revision != checked_revision or current_reference(path) != ref:
        raise ValueError("политика, NameNode или эталон изменились во время проверки")

    status = psql("""
        INSERT INTO guard_hdfs_confirmations(path, matrix_version, ranger_revision, policy_id, policy_version)
        SELECT p.path, m.version, :'revision'::bigint,
               NULLIF(:'policy_id', '')::bigint, NULLIF(:'policy_version', '')::bigint
        FROM placements p CROSS JOIN matrix_versions m
        WHERE p.path = :'path' AND p.materialized AND p.state = 'quarantined'
          AND m.active AND m.version = :'matrix'::integer
        ON CONFLICT DO NOTHING;
    """, path=path, matrix=ref["matrix"], revision=revision,
        policy_id=native["id"] if native else "", policy_version=native["version"] if native else "")
    if status != "INSERT 0 1":
        raise ValueError(f"свидетельство не записано ({status})")
    print(f"CONFIRMED matrix={ref['matrix']} ranger_revision={revision} elapsed_s={perf_counter()-start:.3f}")


async def main(paths):
    host = command("docker", "inspect", "-f",
                   '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}',
                   "ubi148-ranger-ranger-1")
    if not host.startswith("172.30.148."):
        raise ValueError("Ranger Admin вне доверенного контура")
    password = Path("lab/state/ranger/policy-reader-password").read_text().strip()
    check_groups()
    async with httpx.AsyncClient(timeout=10, trust_env=False) as http:
        ranger = RangerAdmin(http, f"http://{host}:6080", SERVICE, "policy-reader", password, "guard-confirm")
        for path in paths:
            await confirm(ranger, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+")
    try:
        asyncio.run(main(parser.parse_args().paths))
    except (ValueError, KeyError, httpx.HTTPError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from None
