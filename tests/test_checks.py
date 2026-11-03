"""Этапы 1–5 комплексной проверки по отдельности."""
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from access_service.app.checks import (Denied, check_object,
                                       check_permission, check_ready,
                                       check_subject, declared_category,
                                       verify_token)
from access_service.app.snapshot import Snapshot
from conftest import AUDIENCE, ISSUER, KEYS, Clock, Store


def stage_of(fn, *args):
    with pytest.raises(Denied) as err:
        fn(*args)
    return err.value.status, err.value.stage


# --- этап 1 -----------------------------------------------------------

def test_valid_token_gives_login():
    token = KEYS.token("petrov")
    assert verify_token(token, KEYS, ISSUER, AUDIENCE) == "petrov"


@pytest.mark.parametrize("token", [
    None,
    KEYS.token("petrov", lifetime=-60),
    KEYS.token("petrov", issuer="http://evil/realms/bigdata"),
    KEYS.token("petrov", audience="other-client"),
    KEYS.token("petrov", key=rsa.generate_private_key(65537, 2048)),
    "not-a-jwt",
])
def test_bad_token_is_401(token):
    assert stage_of(verify_token, token, KEYS, ISSUER, AUDIENCE) == (401, 1)


def test_token_without_username_is_401():
    """Без имени субъекта — отказ этапа 1, а не ошибка 500."""
    now = int(time.time())
    token = jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "iat": now,
                        "exp": now + 300}, KEYS.private, algorithm="RS256")
    assert stage_of(verify_token, token, KEYS, ISSUER, AUDIENCE) == (401, 1)


# --- этап 2 (С3) ------------------------------------------------------

def test_stale_snapshot_is_503():
    clock = Clock()
    snap = Snapshot(max_age=300, clock=clock)
    snap.load(Store().reference())
    check_ready(snap, {}, {})
    clock.now += 301
    assert stage_of(check_ready, snap, {}, {}) == (503, 2)


def test_not_loaded_snapshot_is_503():
    assert stage_of(check_ready, Snapshot(300), {}, {}) == (503, 2)


def test_missing_attributes_is_503():
    snap = Snapshot(300)
    snap.load(Store().reference())
    assert stage_of(check_ready, snap, None, None) == (503, 2)


# --- этап 3 (С2) ------------------------------------------------------

def test_blocked_in_catalog_is_403():
    ref = Store().reference()
    subject = {"enabled": False, "groups": []}
    assert stage_of(check_subject, ref, "ivanov", subject) == (403, 3)


def test_restored_in_catalog_but_blocked_in_reference_is_403():
    """Запись ошибочно восстановлена в каталоге вместе с группами."""
    ref = Store().reference()
    subject = {"enabled": True, "groups": ["analysts"]}
    assert stage_of(check_subject, ref, "ivanov", subject) == (403, 3)


def test_unknown_subject_is_403():
    ref = Store().reference()
    subject = {"enabled": True, "groups": ["analysts"]}
    assert stage_of(check_subject, ref, "stranger", subject) == (403, 3)


# --- этап 4 (С1) ------------------------------------------------------

def test_object_without_category_is_403():
    obj = {"category": None, "state": None}
    assert stage_of(check_object, obj, "OPEN", "read", None) == (403, 4)


def test_unverified_object_closed_for_read():
    obj = {"category": "pdn", "state": "unverified"}
    assert stage_of(check_object, obj, "OPEN", "read", None) == (403, 4)


def test_unverified_object_open_for_placement():
    check_object({"category": "pdn", "state": "unverified"}, "CREATE",
                 "place", None)


def test_new_directory_uses_declared_category():
    check_object({"category": None, "state": None}, "MKDIRS", "place",
                 "pdn")


def test_new_directory_without_category_is_403():
    """Каталог не создаётся по категории родительского каталога."""
    parent = {"category": "anon", "state": "verified"}
    assert stage_of(check_object, parent, "MKDIRS", "place",
                    None) == (403, 4)


# --- этап 5 -----------------------------------------------------------

PDN = {"category": "pdn", "state": "verified"}
ANON = {"category": "anon", "state": "verified"}


def test_analyst_cannot_read_pdn():
    ref = Store().reference()
    subject = {"enabled": True, "groups": ["analysts"]}
    assert stage_of(check_permission, ref, "petrov", subject, PDN,
                    "read", None) == (403, 5)


def test_operator_reads_pdn():
    ref = Store().reference()
    subject = {"enabled": True, "groups": ["pdn_operators"]}
    groups = check_permission(ref, "sidorova", subject, PDN, "read", None)
    assert groups == {"pdn_operators"}


def test_group_from_catalog_only_is_not_confirmed():
    """Группа добавлена в каталоге, но не в эталонном перечне."""
    ref = Store().reference()
    subject = {"enabled": True, "groups": ["analysts", "pdn_operators"]}
    assert stage_of(check_permission, ref, "petrov", subject, PDN,
                    "read", None) == (403, 5)


def test_relabel_requires_right_for_old_category():
    """Смена категории pdn -> anon без права на pdn запрещена."""
    ref = Store().reference()
    subject = {"enabled": True, "groups": ["etl_anon"]}
    assert stage_of(check_permission, ref, "kozlov", subject, PDN,
                    "place", "anon") == (403, 5)


def test_unknown_operation_is_denied():
    ref = Store().reference()
    subject = {"enabled": True, "groups": ["analysts"]}
    assert stage_of(check_permission, ref, "petrov", subject, ANON,
                    None, None) == (403, 5)


def test_declared_category():
    assert declared_category("MKDIRS", {"category": "pdn"}) == "pdn"
    assert declared_category("SETXATTR", {
        "xattr.name": "user.category", "xattr.value": "anon"}) == "anon"
    assert declared_category("SETXATTR", {"xattr.name": "user.x"}) is None
    assert declared_category("OPEN", {"category": "pdn"}) is None
