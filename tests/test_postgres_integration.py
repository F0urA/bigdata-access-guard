"""Optional integration test against an initialized PostgreSQL database.

Set TEST_GUARD_DATABASE_URL to the DSN of a disposable test environment.
"""
import asyncio
import os

import pytest

from policy_guard.app.repo import GuardRepo


@pytest.mark.skipif(not os.getenv("TEST_GUARD_DATABASE_URL"),
                    reason="PostgreSQL integration DSN not configured")
def test_guard_object_queries_work_with_postgres():
    async def check():
        repo = GuardRepo(os.environ["TEST_GUARD_DATABASE_URL"])
        all_objects = await repo.objects()
        unverified = await repo.objects("unverified")
        assert all(obj["state"] == "unverified" for obj in unverified)
        assert all(obj in all_objects for obj in unverified)

    asyncio.run(check())
