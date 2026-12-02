"""Creates the Ranger reader and optionally a writer scoped to the lab service."""
import base64
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


STATE = Path(__file__).resolve().parent / "state" / "ranger"
LOGIN = "policy-reader"
ROLE = "ROLE_ADMIN_AUDITOR"
WRITER = "policy-guard-writer"


def call(base, path, user, password, body=None, method=None):
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = Request(base + path, headers={"Authorization": "Basic " + auth,
                                         "Content-Type": "application/json"},
                      data=None if body is None else json.dumps(body).encode(), method=method)
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def ranger_host():
    host = subprocess.check_output([
        "docker", "inspect", "--format", '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}',
        "ubi148-ranger-ranger-1",
    ], text=True).strip()
    if not host.startswith("172.30.148."):
        raise SystemExit("Ranger is outside the expected lab bridge")
    return host


def ensure_account(base, admin, login, role):
    password_file = STATE / (login + "-password")
    listed = call(base, "/xusers/users?name=" + login, "admin", admin)
    existing = next((row for row in listed["vXUsers"] if row["name"] == login), None)
    if existing is None:
        if not password_file.is_file():
            password_file.write_text("Aa1!" + secrets.token_hex(24), encoding="ascii")
        password = password_file.read_text().strip()
        existing = call(base, "/xusers/secure/users", "admin", admin, {
            "name": login, "firstName": "Policy", "lastName": "Guard", "password": password,
            "userRoleList": [role], "isVisible": 1,
        })
    if existing.get("userRoleList") != [role] or not password_file.is_file():
        raise SystemExit("The existing account does not match the expected Ranger role")
    return password_file.read_text().strip()


def main():
    if sys.argv[1:] not in ([], ["--repair"]):
        raise SystemExit("Usage: provision-policy-reader.py [--repair]")
    base = f"http://{ranger_host()}:6080/service"
    admin = (STATE / "admin-password").read_text().strip()
    os.umask(0o077)
    password = ensure_account(base, admin, LOGIN, ROLE)
    api = "/public/v2/api/service/"
    for service in ("ubi148-hdfs", "tag"):
        call(base, api + "name/" + service, LOGIN, password)
        call(base, api + service + "/policy/", LOGIN, password)
    print(f"Ranger identity {LOGIN} verified with {ROLE}")
    if sys.argv[1:]:
        ensure_account(base, admin, WRITER, "ROLE_USER")
        service = call(base, api + "name/ubi148-hdfs", "admin", admin)
        if service["type"] != "hdfs" or not service["isEnabled"]:
            raise SystemExit("Expected the enabled lab HDFS service")
        key = "service.admin.users"
        users = set(filter(None, service["configs"].get(key, "").split(",")))
        if WRITER not in users:
            service["configs"][key] = ",".join(sorted(users | {WRITER}))
            saved = call(base, api + str(service["id"]), "admin", admin, service, "PUT")
            if WRITER not in saved["configs"].get(key, "").split(","):
                raise SystemExit("Ranger did not confirm the service-scoped writer")
        print(f"Ranger identity {WRITER} scoped to ubi148-hdfs")


if __name__ == "__main__":
    try:
        main()
    except HTTPError as exc:
        raise SystemExit(f"Ranger request failed with HTTP {exc.code} at {exc.url}") from None
