"""Сквозные сценарии: сервис доступа, policy-guard и reconciler
на эмуляторе Ranger и HDFS (рисунки 5–7)."""
import httpx

from access_service.app import main as access
from conftest import FailingRedis, run
from policy_guard.app.verify import check_policies, verify_object
from reconciler.app.main import run_cycle
from conftest import FakeReferenceRepo

HR = "/webhdfs/v1/data/marts/hr"
STAFF = HR + "/staff.parquet"
SALES = "/webhdfs/v1/data/marts/sales/report.parquet"


def client(env):
    access.app.state.ctx = env.ctx
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=access.app),
                             base_url="http://access")


def auth(env, login):
    return {"Authorization": "Bearer " + env.keys.token(login)}


def decisions(env):
    return [e for e in env.router.events if e["kind"] == "access_decision"]


def test_c1_new_object_closed_until_verified_then_fixed(env):
    async def scenario():
        async with client(env) as c:
            r = await c.put(HR, params={"op": "MKDIRS", "category": "pdn"},
                            headers=auth(env, "sidorova"))
            assert r.status_code == 200
            assert env.store.objects["/data/marts/hr"]["state"] \
                == "unverified"
            r = await c.put(STAFF, params={"op": "CREATE"},
                            content=b"staff;pdn",
                            headers=auth(env, "sidorova"))
            assert r.status_code == 201

            # без паттерна унаследованная политика выдаёт данные (С1)
            direct = await env.http.get(
                "http://emulator:8000" + STAFF,
                params={"op": "OPEN", "user.name": "petrov"})
            assert direct.status_code == 200

            r = await c.get(STAFF, params={"op": "OPEN"},
                            headers=auth(env, "petrov"))
            assert r.status_code == 403
            assert "этап 4" in decisions(env)[-1]["reason"]

            await verify_object(env.guard, "/data/marts/hr", "pdn")
            assert env.store.objects["/data/marts/hr"]["state"] \
                == "verified"
            kinds = [e["kind"] for e in env.router.events]
            assert "inheritance_fixed" in kinds
            assert kinds[-1] == "object_verified"

            # исправление в Ranger: прямой запрос тоже отклоняется
            direct = await env.http.get(
                "http://emulator:8000" + STAFF,
                params={"op": "OPEN", "user.name": "petrov"})
            assert direct.status_code == 403

            env.clock.now += 61                 # истекло время жизни ключа
            r = await c.get(STAFF, params={"op": "OPEN"},
                            headers=auth(env, "petrov"))
            assert r.status_code == 403
            assert "этап 5" in decisions(env)[-1]["reason"]

            r = await c.get(STAFF, params={"op": "OPEN"},
                            headers=auth(env, "sidorova"))
            assert r.status_code == 200 and r.content == b"staff;pdn"
    run(scenario())


def test_c1_placement_fails_closed_when_guard_down(env):
    async def scenario():
        env.router.guard_up = False
        async with client(env) as c:
            r = await c.put(HR, params={"op": "MKDIRS", "category": "pdn"},
                            headers=auth(env, "sidorova"))
        assert r.status_code == 503
        assert "/data/marts/hr" not in env.store.objects
    run(scenario())


def test_c1_analyst_cannot_place_pdn(env):
    async def scenario():
        async with client(env) as c:
            r = await c.put(HR, params={"op": "MKDIRS", "category": "pdn"},
                            headers=auth(env, "petrov"))
        assert r.status_code == 403
        assert env.router.hdfs_calls == 0
    run(scenario())


def test_c1_widened_policy_is_restored(env):
    async def scenario():
        await check_policies(env.guard)          # базовая проверенная версия
        assert env.store.policy_versions[1]["version"] == 1
        await env.http.post("http://emulator:8000/emulator/faults/"
                            "widen-policy/1", params={"group": "contractors"})
        await check_policies(env.guard)
        restored = await env.ranger.download(None)
        groups = restored[1][0]["policyItems"][0]["groups"]
        assert groups == ["analysts", "pdn_operators"]
        assert any(e["kind"] == "policy_restored"
                   for e in env.router.events)
    run(scenario())


def test_c2_restored_account_denied_and_rolled_back(env):
    async def scenario():
        await env.http.post("http://emulator:8000/emulator/faults/"
                            "usersync-restore/ivanov")
        env.ctx.directory.users["ivanov"] = {"enabled": True,
                                             "groups": ["analysts"]}
        async with client(env) as c:
            r = await c.get(SALES, params={"op": "OPEN"},
                            headers=auth(env, "ivanov"))
        assert r.status_code == 403
        assert "этап 3" in decisions(env)[-1]["reason"]
        assert env.router.hdfs_calls == 0

        # учётная запись kozlov нужна только модульным тестам этапа 5
        del env.store.subjects["kozlov"], env.store.groups["kozlov"]
        repo = FakeReferenceRepo(env.store)
        await run_cycle(env.ranger, repo, env.guard.audit)
        members = await env.ranger.group_users()
        assert {"name": "analysts", "userId": 3} not in members
        high = [e for e in env.router.events
                if e["kind"] == "inactive_member"]
        assert high and high[0]["severity"] == "high"
        assert env.router.events[-1]["reason"] \
            == "сверка выполнена, расхождений — 1"

        await run_cycle(env.ranger, repo, env.guard.audit)
        assert env.router.events[-1]["reason"] \
            == "сверка выполнена, расхождений — 0"
    run(scenario())


def test_c2_reconcile_failure_still_reported(env):
    async def scenario():
        await env.http.post("http://emulator:8000/emulator/faults/"
                            "admin-down", params={"on": True})
        await run_cycle(env.ranger, FakeReferenceRepo(env.store),
                        env.guard.audit)
        assert env.router.events[-1]["kind"] == "reconcile_failed"
    run(scenario())


def test_c3_stale_snapshot_fails_closed(env):
    async def scenario():
        env.clock.now += 301
        async with client(env) as c:
            r = await c.get(SALES, params={"op": "OPEN"},
                            headers=auth(env, "petrov"))
            ready = await c.get("/health/ready")
        assert r.status_code == 503 and ready.status_code == 503
        assert env.router.hdfs_calls == 0
        assert decisions(env)[-1]["result"] == "denied:503"
    run(scenario())


def test_c3_pip_unavailable_fails_closed(env):
    async def scenario():
        env.ctx.redis = FailingRedis(env.clock)
        async with client(env) as c:
            r = await c.get(SALES, params={"op": "OPEN"},
                            headers=auth(env, "petrov"))
        assert r.status_code == 503
    run(scenario())


def test_legitimate_read_and_audit_on_every_outcome(env):
    async def scenario():
        async with client(env) as c:
            ok = await c.get(SALES, params={"op": "OPEN"},
                             headers=auth(env, "petrov"))
            no_token = await c.get(SALES, params={"op": "OPEN"})
        assert ok.status_code == 200 and ok.content == b"sales;anon"
        assert no_token.status_code == 401
        results = [e["result"] for e in decisions(env)]
        assert results == ["allowed:200", "denied:401"]
    run(scenario())


def test_hdfs_refusal_passed_to_subject(env):
    """Матрица разрешает, но штатная СРД отказывает: итог — отказ."""
    async def scenario():
        policy = (await env.ranger.download(None))[1][0]
        policy["policyItems"][0]["groups"] = ["pdn_operators"]
        await env.ranger.update_policy(1, policy)
        async with client(env) as c:
            r = await c.get(SALES, params={"op": "OPEN"},
                            headers=auth(env, "petrov"))
        assert r.status_code == 403
        assert "AccessControlException" in r.text
        assert decisions(env)[-1]["result"] == "hdfs_denied:403"
    run(scenario())


def test_c1_directory_without_category_not_created(env):
    """Каталог без заявленной категории не создаётся мимо реестра."""
    async def scenario():
        async with client(env) as c:
            r = await c.put("/webhdfs/v1/data/marts/sales/new",
                            params={"op": "MKDIRS"},
                            headers=auth(env, "sidorova"))
        assert r.status_code == 403
        assert "этап 4" in decisions(env)[-1]["reason"]
        assert env.router.hdfs_calls == 0
    run(scenario())


def test_c1_direct_grant_to_user_is_denied(env):
    """Рекурсивная политика выдаёт чтение учётной записи напрямую."""
    async def scenario():
        policy = (await env.ranger.download(None))[1][0]
        policy["policyItems"][0]["groups"] = ["pdn_operators"]
        policy["policyItems"].append({
            "users": ["petrov"],
            "accesses": [{"type": "read", "isAllowed": True}]})
        await env.ranger.update_policy(1, policy)
        async with client(env) as c:
            await c.put(HR, params={"op": "MKDIRS", "category": "pdn"},
                        headers=auth(env, "sidorova"))
            await c.put(STAFF, params={"op": "CREATE"},
                        content=b"staff;pdn", headers=auth(env, "sidorova"))
        direct = await env.http.get(
            "http://emulator:8000" + STAFF,
            params={"op": "OPEN", "user.name": "petrov"})
        assert direct.status_code == 200          # утечка по С1
        await verify_object(env.guard, "/data/marts/hr", "pdn")
        direct = await env.http.get(
            "http://emulator:8000" + STAFF,
            params={"op": "OPEN", "user.name": "petrov"})
        assert direct.status_code == 403
        fixed = [e for e in env.router.events
                 if e["kind"] == "inheritance_fixed"]
        assert fixed[-1]["reason"] == "запрет для user petrov"
    run(scenario())


def test_subject_cannot_choose_hdfs_identity_or_path(env):
    """doas и delegation субъекта отбрасываются, путь нормализуется."""
    async def scenario():
        async with client(env) as c:
            r = await c.get(
                "/webhdfs/v1/data/marts/hr/%2E%2E/sales/report.parquet",
                params={"op": "OPEN", "doas": "sidorova",
                        "delegation": "token-of-sidorova"},
                headers=auth(env, "petrov"))
        assert r.status_code == 200
        url = env.router.hdfs_urls[-1]
        assert url.path == "/webhdfs/v1/data/marts/sales/report.parquet"
        assert url.params["doas"] == "petrov"
        assert "delegation" not in url.params
        assert decisions(env)[-1]["object"] \
            == "/data/marts/sales/report.parquet"
    run(scenario())
