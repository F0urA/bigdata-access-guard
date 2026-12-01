"""Чтение учётных записей и групп через Keycloak Admin REST."""
import time
from urllib.parse import quote


class KeycloakDirectory:
    """Состояние учётной записи и группы по данным Keycloak."""

    def __init__(self, http, base_url, realm, client_id, secret):
        self.http = http
        self.admin = "%s/admin/realms/%s" % (base_url, realm)
        self.token_url = ("%s/realms/%s/protocol/openid-connect/token"
                          % (base_url, realm))
        self.client = (client_id, secret)
        self._token, self._expires = None, 0.0

    async def _admin_token(self):
        # сервисная учётная запись клиента access-service имеет только
        # роль view-users: паттерн читает каталог, но не изменяет его
        if self._token and time.monotonic() < self._expires - 10:
            return self._token
        resp = await self.http.post(self.token_url, data={
            "grant_type": "client_credentials",
            "client_id": self.client[0], "client_secret": self.client[1]})
        resp.raise_for_status()
        body = resp.json()
        self._token = body["access_token"]
        self._expires = time.monotonic() + body["expires_in"]
        return self._token

    async def user_attrs(self, login, subject_id=None):
        headers = {"Authorization": "Bearer " + await self._admin_token()}
        inactive = {"enabled": False, "groups": []}
        if subject_id is None:
            resp = await self.http.get(
                self.admin + "/users", headers=headers,
                params={"username": login, "exact": "true", "max": 2})
            resp.raise_for_status()
            users = resp.json()
            if not users:
                return inactive
            if len(users) != 1:
                raise ValueError("неоднозначный субъект в Keycloak")
            user = users[0]
        else:
            resp = await self.http.get(
                self.admin + "/users/" + quote(subject_id, safe=""), headers=headers)
            if resp.status_code == 404:
                return inactive
            resp.raise_for_status()
            user = resp.json()
            if user["id"] != subject_id:
                return inactive
        if user["username"] != login or user["enabled"] is not True:
            return inactive
        group_url = "%s/users/%s/groups" % (self.admin, quote(user["id"], safe=""))
        groups = set()
        for offset in range(0, 1000, 100):
            resp = await self.http.get(group_url, headers=headers,
                                       params={"first": offset, "max": 100})
            resp.raise_for_status()
            page = resp.json()
            groups.update(g["name"] for g in page if g["path"] == "/" + g["name"])
            if len(page) < 100:
                return {"enabled": True, "groups": sorted(groups)}
        raise ValueError("превышен лимит групп субъекта в Keycloak")
