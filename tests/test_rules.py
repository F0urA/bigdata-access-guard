"""Вычисление политик Ranger и поиск расхождений с эталоном."""
from policy_guard.app.verify import (covers, deny_policy,
                                     opened_by_policies)
from reconciler.app.reconcile import Discrepancy, find_discrepancies


def policy(values, recursive=True, allow=(), deny=(), excludes=False,
           enabled=True, users=()):
    read = [{"type": "read", "isAllowed": True}]
    return {"isEnabled": enabled,
            "resources": {"path": {"values": values,
                                   "isRecursive": recursive,
                                   "isExcludes": excludes}},
            "policyItems": [{"groups": list(allow), "users": list(users),
                             "accesses": read}],
            "denyPolicyItems": [{"groups": list(deny), "accesses": read}]}


def test_recursive_policy_covers_new_directory():
    p = policy(["/data/marts"])
    assert covers(p, "/data/marts/hr")
    assert covers(p, "/data/marts/hr/staff.parquet")
    assert not covers(p, "/data/raw/hr")


def test_non_recursive_policy_covers_only_itself():
    p = policy(["/data/marts"], recursive=False)
    assert covers(p, "/data/marts")
    assert not covers(p, "/data/marts/hr")


def test_excludes_inverts_match():
    assert not covers(policy(["/data/marts"], excludes=True),
                      "/data/marts/hr")


def test_inherited_read_and_deny():
    policies = [policy(["/data/marts"], allow=["analysts",
                                               "pdn_operators"])]
    assert opened_by_policies("/data/marts/hr", policies) \
        == {("group", "analysts"), ("group", "pdn_operators")}
    policies.append(policy(["/data/marts/hr"], deny=["analysts"]))
    assert opened_by_policies("/data/marts/hr", policies) \
        == {("group", "pdn_operators")}


def test_direct_grant_to_user_is_visible():
    """Право выдано учётной записи напрямую, а не группе."""
    p = policy(["/data/marts"], users=["petrov"])
    assert opened_by_policies("/data/marts/hr", [p]) \
        == {("user", "petrov")}
    deny = deny_policy("hadoopdev", "/data/marts/hr",
                       {("group", "analysts"), ("user", "petrov")})
    item = deny["denyPolicyItems"][0]
    assert item["groups"] == ["analysts"] and item["users"] == ["petrov"]


def test_disabled_policy_ignored():
    p = policy(["/data/marts"], allow=["analysts"], enabled=False)
    assert opened_by_policies("/data/marts/hr", [p]) == set()


def test_three_kinds_of_discrepancy():
    members = {("ivanov", "analysts"), ("petrov", "analysts"),
               ("petrov", "pdn_operators")}
    subjects = {"ivanov": "blocked", "petrov": "active",
                "sidorova": "active"}
    groups = {"petrov": {"analysts"}, "sidorova": {"pdn_operators"}}
    assert find_discrepancies(members, subjects, groups) == [
        Discrepancy("inactive_member", "ivanov", "analysts"),
        Discrepancy("extra_member", "petrov", "pdn_operators"),
        Discrepancy("missing_member", "sidorova", "pdn_operators"),
    ]


def test_no_discrepancies():
    members = {("petrov", "analysts")}
    assert find_discrepancies(members, {"petrov": "active"},
                              {"petrov": {"analysts"}}) == []
