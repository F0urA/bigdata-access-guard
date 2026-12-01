"""Creates and validates the read-only policy account in the lab Ranger."""
import base64
import json
import os
import secrets
import subprocess
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


STATE = Path(__file__).resolve().parent / "state" / "ranger"
LOGIN = "policy-reader"
ROLE = "ROLE_ADMIN_AUDITOR"


def call(base, path, user, password, body=None):
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = Request(base + path, headers={"Authorization": "Basic " + auth,
                                         "Content-Type": "application/json"},
                      data=None if body is None else json.dumps(body).encode())
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def main():
    host = subprocess.check_output([
        "docker", "inspect", "--format", '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}',
        "ubi148-ranger-ranger-1",
    ], text=True).strip()
    if not host.startswith("172.30.148."):
        raise SystemExit("Ranger is outside the expected lab bridge")
    base = f"http://{host}:6080/service"
    admin = (STATE / "admin-password").read_text().strip()
    password_file = STATE / "policy-reader-password"
    os.umask(0o077)
    path = "/xusers/secure/users"
    listed = call(base, "/xusers/users?name=" + LOGIN, "admin", admin)
    existing = next((row for row in listed["vXUsers"] if row["name"] == LOGIN), None)
    if existing is None:
        if not password_file.is_file():
            password_file.write_text("Aa1!" + secrets.token_hex(24), encoding="ascii")
        password = password_file.read_text().strip()
        existing = call(base, path, "admin", admin, {
            "name": LOGIN, "firstName": "Policy", "lastName": "Reader", "password": password,
            "userRoleList": [ROLE], "isVisible": 1,
        })
    if existing.get("userRoleList") != [ROLE] or not password_file.is_file():
        raise SystemExit("The existing account does not match the lab reader configuration")
    password = password_file.read_text().strip()
    api = "/public/v2/api/service/"
    for service in ("ubi148-hdfs", "tag"):
        call(base, api + "name/" + service, LOGIN, password)
        call(base, api + service + "/policy/", LOGIN, password)
    print(f"Ranger identity {LOGIN} verified with {ROLE}")


if __name__ == "__main__":
    try:
        main()
    except HTTPError as exc:
        raise SystemExit(f"Ranger request failed with HTTP {exc.code} at {exc.url}") from None
