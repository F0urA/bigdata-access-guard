"""Регрессия безопасной коррекции нативных политик и карантина."""
from unittest.mock import AsyncMock

import httpx
import pytest

from conftest import run
from policy_guard.app.inspection import (
    compiled_policies,
    correction_name,
    correction_policy,
    inspect_cycle,
    potential_excess,
)
from reconciler.app.reconcile import Discrepancy, inspect_directory

ROOT = "/data/marts/sales/incoming"
PATH = ROOT + "/restricted/item"
SERVICE = "ubi148-hdfs"


def allow(path, recursive, *groups):
    return {"id": 8, "version": 1, "name": "baseline",
            "resources": {"path": {"values": [path], "isRecursive": recursive}},
            "policyItems": [{"groups": list(groups), "accesses": [{"type": "read", "isAllowed": True}]}]}


class Lab:
    def __init__(self, policy):
        self.matrix = 1
        self.groups = {"pdn_operators"}
        self.revision = 8
        self.state = "verified"
        self.policies = [policy]
        self.proof = None
        self.audit = AsyncMock()
        self.writer = AsyncMock()
        self.writer.create_hdfs_correction.side_effect = self.create_hdfs_correction
        self.ranger = AsyncMock(service=SERVICE)
        self.ranger.hdfs_snapshot.side_effect = self.snapshot
        self.ranger.policy_by_name.side_effect = self.get_policy

    async def audit_reference(self, root):
        assert root == ROOT
        return self.matrix, [], [(PATH, "pdn", self.state)], {"pdn": self.groups.copy()}

    async def update_placement(self, path, previous, state, matrix):
        assert path == PATH and self.state == previous and self.matrix == matrix
        self.state = state
        return True

    async def hdfs_confirmed(self, path, matrix, revision, prior_correction=None):
        return self.proof == (path, matrix, revision)

    async def snapshot(self):
        return self.revision, self.policies.copy()

    async def get_policy(self, name):
        return next((p for p in self.policies if p["name"] == name), None)

    async def create_hdfs_correction(self, body):
        assert self.state == "quarantined"
        assert not await self.get_policy(body["name"])
        self.revision += 1
        saved = {**body, "id": 9, "version": 1}
        self.policies.append(saved)
        return saved

    async def cycle(self):
        version, policies = await self.snapshot()
        return await inspect_cycle(policies, self, self.audit, ROOT, "hdfs",
                                   ranger=self.ranger, writer=self.writer, revision=version)


@pytest.mark.parametrize(("resource", "recursive", "classification"), [
    (PATH, False, "direct"),
    (ROOT, True, "recursive"),
])
def test_excess_requires_native_readback_and_hdfs_confirmation(resource, recursive, classification):
    async def scenario():
        lab = Lab(allow(resource, recursive, "analysts", "pdn_operators"))
        excess = potential_excess(PATH, "pdn", {"pdn": lab.groups}, compiled_policies(lab.policies), "hdfs")
        assert excess == {classification: {("group", "analysts")}}
        assert await lab.cycle() == 1
        lab.writer.create_hdfs_correction.assert_awaited_once_with(
            correction_policy(SERVICE, PATH, lab.groups, "hdfs"))
        assert lab.ranger.policy_by_name.await_count == 2
        fix = lab.policies[-1]
        assert fix["resources"]["path"]["isRecursive"] is False
        assert fix["policyPriority"] == 1
        assert fix["denyPolicyItems"][0]["groups"] == ["public"]
        assert fix["denyExceptions"][0]["groups"] == ["pdn_operators"]
        assert "policyItems" not in fix
        for revision in (None, 8, 9):
            lab.proof = (PATH, 1, revision) if revision else None
            await lab.cycle()
            assert lab.state == ("verified" if revision == 9 else "quarantined")
        lab.writer.create_hdfs_correction.assert_awaited_once()
    run(scenario())


def test_changed_reference_never_replays_previous_allow_or_reuses_proof():
    async def scenario():
        lab = Lab(allow(ROOT, True, "analysts", "pdn_operators"))
        await lab.cycle()
        lab.proof = (PATH, 1, lab.revision)
        await lab.cycle()
        assert lab.state == "verified"
        lab.matrix = 2
        lab.groups = {"analysts"}
        await lab.cycle()
        assert lab.state == "quarantined"
        lab.writer.create_hdfs_correction.assert_awaited_once()
        assert lab.audit.send.await_args.args == ("ranger_repair", "review")
    run(scenario())


def test_concurrent_administrator_change_defers_create():
    async def scenario():
        lab = Lab(allow(ROOT, True, "analysts", "pdn_operators"))
        lab.ranger.hdfs_snapshot.side_effect = None
        lab.ranger.hdfs_snapshot.return_value = (9, [allow(ROOT, True, "pdn_operators")])
        await lab.cycle()
        lab.writer.create_hdfs_correction.assert_not_awaited()
        assert lab.state == "quarantined"
        assert lab.audit.send.await_args.args == ("ranger_repair", "retry")
    run(scenario())


def test_repair_retries_after_ranger_outage_without_releasing_quarantine():
    async def scenario():
        lab = Lab(allow(ROOT, True, "analysts", "pdn_operators"))
        lab.writer.create_hdfs_correction.side_effect = [
            httpx.ConnectError("unavailable"), httpx.ReadTimeout("response lost")]
        await lab.cycle()
        assert lab.state == "quarantined"
        assert lab.audit.send.await_args.args == ("ranger_repair", "retry")
        await lab.cycle()
        assert lab.state == "quarantined"
        lab.writer.create_hdfs_correction.side_effect = lab.create_hdfs_correction
        await lab.cycle()
        assert lab.state == "quarantined"
        assert len(lab.policies) == 2
        lab.proof = (PATH, 1, lab.revision)
        await lab.cycle()
        assert lab.state == "verified"
        assert lab.writer.create_hdfs_correction.await_count == 3
    run(scenario())


def test_name_collision_and_unmanaged_override_are_left_for_review():
    async def scenario():
        lab = Lab(allow(ROOT, True, "analysts", "pdn_operators"))
        invalid = {**allow(PATH, False, "analysts"), "id": 9, "name": correction_name(PATH)}
        lab.policies.append(invalid)
        await lab.cycle()
        assert lab.state == "quarantined"
        lab.writer.create_hdfs_correction.assert_not_awaited()
        lab.policies[-1] = {**invalid, "name": "administrator", "policyPriority": 1}
        await lab.cycle()
        assert lab.audit.send.await_args.args == ("ranger_repair", "review")
    run(scenario())


def test_lost_create_response_is_reconciled_without_duplicate():
    async def scenario():
        lab = Lab(allow(ROOT, True, "analysts", "pdn_operators"))

        async def lost_response(body):
            await lab.create_hdfs_correction(body)
            raise httpx.ReadTimeout("response lost")

        lab.writer.create_hdfs_correction.side_effect = lost_response
        await lab.cycle()
        await lab.cycle()
        assert lab.state == "quarantined"
        lab.writer.create_hdfs_correction.assert_awaited_once()
        lab.proof = (PATH, 1, lab.revision)
        await lab.cycle()
        assert lab.state == "verified"
    run(scenario())


def test_directory_reconciliation_reports_restored_membership_without_mutation():
    async def scenario():
        directory = AsyncMock()
        directory.user_attrs.return_value = {"enabled": True, "groups": {"analysts"}}
        repo = AsyncMock()
        repo.reference.return_value = ({"test_user": "blocked"}, {})
        audit = AsyncMock()
        assert await inspect_directory(directory, repo, audit) == [
            Discrepancy("inactive_account", "test_user", ""),
            Discrepancy("inactive_member", "test_user", "analysts"),
        ]
        assert [call[0] for call in directory.method_calls] == ["user_attrs"]
        assert audit.send.await_args.args == ("inactive_member", "reported")
    run(scenario())
