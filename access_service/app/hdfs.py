"""Этап 6: передача разрешённого запроса в HDFS и размещение объектов."""
import logging

import httpx
from fastapi import Response

from .attrs import forget_object, object_candidates
from .checks import CATEGORY_XATTR, Denied

log = logging.getLogger("access-service")

# параметры, которые не передаются в HDFS: категорию при создании
# каталога паттерн устанавливает отдельной операцией SETXATTR, а от
# чьего имени выполняется запрос, задаёт только сам паттерн
OWN_PARAMS = {"category", "doas", "user.name", "delegation"}


async def forward_to_hdfs(ctx, method, path, params, login, body=b""):
    """Передаёт запрос от имени субъекта через прокси-пользователя.

    Плагин Ranger в HDFS проверяет запрос с параметром doas, поэтому
    данные выдаются только при разрешении и паттерна, и штатной СРД.
    Отказ HDFS возвращается субъекту с его кодом.
    """
    query = {k: v for k, v in params.items() if k not in OWN_PARAMS}
    query.update({"user.name": ctx.proxy_user, "doas": login})
    try:
        resp = await ctx.http.request(
            method, "%s/webhdfs/v1%s" % (ctx.hdfs_url, path),
            params=query, content=body, follow_redirects=True)
    except httpx.HTTPError:
        raise Denied(503, 6, "HDFS недоступна")
    return Response(resp.content, resp.status_code,
                    media_type=resp.headers.get("content-type"))


async def place_object(ctx, path, login, category):
    """Создание каталога или смена его категории (сценарий С1).

    Субъект получает ответ только после того, как сервис верификации
    внёс объект в реестр с состоянием «не проверен»; до проверки
    каталог закрыт на чтение.
    """
    path, _ = object_candidates(path)
    for op, extra in (("MKDIRS", {}),
                      ("SETXATTR", {"xattr.name": CATEGORY_XATTR,
                                    "xattr.value": category,
                                    "flag": "CREATE,REPLACE"})):
        resp = await forward_to_hdfs(
            ctx, "PUT", path, {"op": op, **extra}, login)
        if resp.status_code >= 400:
            return resp
    try:
        note = await ctx.http.post(
            ctx.guard_url + "/objects",
            json={"path": path, "category": category}, timeout=5.0)
        note.raise_for_status()
    except httpx.HTTPError:
        raise Denied(503, 6, "объект не внесён в реестр policy-guard")
    try:
        await forget_object(ctx.redis, path)
    except Exception as exc:
        # объект уже в реестре; прежний ключ истечёт через ATTRS_TTL
        log.warning("ключ объекта %s не удалён: %s", path, exc)
    return Response('{"boolean": true, "state": "unverified"}', 200,
                    media_type="application/json")
