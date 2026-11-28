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
            "GET", self.base + "/plugins/policies/download/" + self.service,
            auth=self.auth, params=params)
        if resp.status_code == 304:
            return None
        resp.raise_for_status()
        body = resp.json()
        return body["policyVersion"], body.get("policies", [])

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
