"""Эмулятор повторяет поведение Ranger Admin и WebHDFS."""
from fastapi.testclient import TestClient

from emulator.app import main as emulator

AUTH = ("admin", "rangerpass")


def setup_function():
    emulator.reset()


def test_policy_download_not_modified():
    c = TestClient(emulator.app)
    url = "/service/plugins/policies/download/hadoopdev"
    first = c.get(url, auth=AUTH)
    version = first.json()["policyVersion"]
    assert c.get(url, params={"lastKnownVersion": version},
                 auth=AUTH).status_code == 304


def test_admin_requires_credentials():
    c = TestClient(emulator.app)
    r = c.get("/service/xusers/users", auth=("admin", "wrong"))
    assert r.status_code == 401


def test_webhdfs_denies_with_remote_exception():
    c = TestClient(emulator.app)
    r = c.get("/webhdfs/v1/data/marts/sales/report.parquet",
              params={"op": "OPEN", "user.name": "ivanov"})
    assert r.status_code == 403
    assert r.json()["RemoteException"]["exception"] \
        == "AccessControlException"
