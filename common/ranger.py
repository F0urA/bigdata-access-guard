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

    async def hdfs_policies(self):
        """Согласованный снимок Public API для консервативной сверки allow."""
        service = quote(self.service, safe="")
        before = await self._service_metadata(service)
        if before["name"] != self.service or before["type"] != "hdfs" or not before["isEnabled"]:
            raise ValueError("неподдерживаемый сервис Ranger HDFS")
        policies = await self._policies_by_service(service)
        if before.get("tagService"):
            tag = quote(before["tagService"], safe="")
            tags_before = await self._service_metadata(tag)
            if tags_before["type"] != "tag":
                raise ValueError("ожидается сервис тегов Ranger")
            if tags_before["isEnabled"] and any(
                    policy.get("isEnabled", True) and any(policy.get(field) for field in (
                        "policyItems", "allowExceptions", "dataMaskPolicyItems", "rowFilterPolicyItems"))
                    for policy in await self._policies_by_service(tag)):
                raise ValueError("теги с разрешающими или преобразующими правилами не поддерживаются")
            tags_after = await self._service_metadata(tag)
            if (tags_after["policyVersion"], tags_after["isEnabled"]) != (
                    tags_before["policyVersion"], tags_before["isEnabled"]):
                raise ValueError("политики тегов Ranger изменились во время чтения")
        after = await self._service_metadata(service)
        if after["policyVersion"] != before["policyVersion"] or after.get("tagService") != before.get("tagService"):
            raise ValueError("конфигурация Ranger изменилась во время чтения")
        return policies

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
