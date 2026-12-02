"""Клиент REST-интерфейса Apache Ranger Admin.

Пути и поля сверены с исходным кодом Apache Ranger (классы ServiceREST,
PublicAPIsv2, XUserREST, RangerPolicy, ServicePolicies).
"""
from urllib.parse import quote

import httpx


class RangerAdmin:
    def __init__(self, http: httpx.AsyncClient, base_url, service,
                 user, password, plugin_id):
        self.http = http
        self.base = base_url.rstrip("/") + "/service"
        self.service = service
        self.auth = (user, password)
        self.plugin_id = plugin_id

    async def _call(self, method, path, **kw):
        resp = await self.http.request(method, self.base + path,
                                       auth=self.auth, **kw)
        resp.raise_for_status()
        return resp

    async def download(self, last_known_version):
        """Набор политик сервиса — тем же обращением, что у плагинов.

        Возвращает (номер версии, политики) либо None, если набор не
        изменился с последней известной версии (ответ 304).
        """
        params = {"pluginId": self.plugin_id}
        if last_known_version is not None:
            params["lastKnownVersion"] = last_known_version
        resp = await self.http.request(
            "GET", self.base + "/plugins/policies/download/" + quote(self.service, safe=""),
            auth=self.auth, params=params)
        if resp.status_code == 304:
            return None
        resp.raise_for_status()
        body = resp.json()
        return body["policyVersion"], body.get("policies", [])

    async def _policies_by_service(self, service):
        policies = {}
        for offset in range(0, 10000, 100):
            response = await self._call("GET", f"/public/v2/api/service/{service}/policy/",
                                        params={"startIndex": offset, "pageSize": 100})
            page = response.json()
            if not isinstance(page, list):
                raise ValueError("неожиданный формат политик Ranger")
            for policy in page:
                if policy["id"] in policies:
                    raise ValueError("повтор политики при чтении страниц Ranger")
                policies[policy["id"]] = policy
            if len(page) < 100:
                return list(policies.values())
        raise ValueError("превышен лимит политик Ranger")

    async def _service_metadata(self, service):
        return (await self._call("GET", "/public/v2/api/service/name/" + service)).json()

    async def hdfs_snapshot(self):
        """Версия сервиса и согласованный снимок политик из Public API."""
        service = quote(self.service, safe="")
        before = await self._service_metadata(service)
        if before["name"] != self.service or before["type"] != "hdfs" or not before["isEnabled"]:
            raise UnsupportedRangerService("неподдерживаемый сервис Ranger HDFS")
        policies = await self._policies_by_service(service)
        if before.get("tagService"):
            tag = quote(before["tagService"], safe="")
            tags_before = await self._service_metadata(tag)
            if tags_before["type"] != "tag":
                raise UnsupportedRangerService("ожидается сервис тегов Ranger")
            if tags_before["isEnabled"] and any(
                    policy.get("isEnabled", True) and any(policy.get(field) for field in (
                        "policyItems", "dataMaskPolicyItems", "rowFilterPolicyItems"))
                    for policy in await self._policies_by_service(tag)):
                raise UnsupportedRangerService("теги с разрешениями или преобразованиями вне модели")
            tags_after = await self._service_metadata(tag)
            if (tags_after["policyVersion"], tags_after["isEnabled"]) != (
                    tags_before["policyVersion"], tags_before["isEnabled"]):
                raise ValueError("политики тегов Ranger изменились во время чтения")
        after = await self._service_metadata(service)
        revision = before["policyVersion"]
        keys = ("id", "name", "type", "isEnabled", "policyVersion", "tagService")
        if type(revision) is not int or any(after.get(key) != before.get(key) for key in keys):
            raise ValueError("конфигурация Ranger изменилась во время чтения")
        return revision, policies

    async def policy_by_name(self, name):
        service = quote(self.service, safe="")
        name = quote(name, safe="")
        try:
            response = await self._call("GET", f"/public/v2/api/service/{service}/policy/{name}")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        return response.json()

    async def create_hdfs_correction(self, policy):
        # Ranger's create endpoint also supports upsert flags. Do not send them.
        response = await self._call("POST", "/public/v2/api/policy/", json=policy)
        return response.json()

    async def create_policy(self, policy):
        resp = await self._call("POST", "/public/v2/api/policy",
                                json=policy)
        return resp.json()

    async def update_policy(self, policy_id, policy):
        resp = await self._call(
            "PUT", "/public/v2/api/policy/%d" % policy_id, json=policy)
        return resp.json()

    async def users(self):
        resp = await self._call("GET", "/xusers/users",
                                params={"pageSize": 100000})
        return resp.json().get("vXUsers", [])

    async def group_users(self):
        resp = await self._call("GET", "/xusers/groupusers",
                                params={"pageSize": 100000})
        return resp.json().get("vXGroupUsers", [])

    async def remove_member(self, group, user):
        await self._call("DELETE", "/xusers/group/%s/user/%s"
                         % (quote(group), quote(user)))


class UnsupportedRangerService(ValueError):
    """Конфигурация сервиса не входит в поддерживаемую модель."""
