"""Публикация реестра после сверки и отказ при смене версии PAP."""
from unittest.mock import AsyncMock

from policy_guard.app.inspection import inspect_cycle
from conftest import run


ROOT = "/data/marts/sales/incoming"
FILE = ROOT + "/data.bin"


def test_guard_publishes_only_committed_matching_version():
    async def scenario():
        repo = AsyncMock()
        repo.audit_reference.return_value = (7, [], [(FILE, "anon", "unverified")],
                                             {"anon": {"analysts"}})
        repo.update_placement.side_effect = [False, True]
        audit = AsyncMock()
        approved_policy = {
            "resources": {"path": {"values": [ROOT], "isRecursive": True}},
            "policyItems": [{"groups": ["analysts"], "accesses": [{"type": "read", "isAllowed": True}]}],
        }
        assert await inspect_cycle([approved_policy], repo, audit, ROOT) == 0
        assert audit.send.await_count == 0
        assert await inspect_cycle([approved_policy], repo, audit, ROOT) == 0
        repo.update_placement.assert_awaited_with(FILE, "unverified", "verified", 7)
        audit.send.assert_awaited_once()
    run(scenario())
