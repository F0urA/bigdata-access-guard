"""Потоковый WebHDFS через HTTPS и Kerberos."""
import asyncio
import base64
import binascii
import json
import re

import anyio
import httpx
from fastapi.responses import StreamingResponse
from prometheus_client import Counter
from starlette.background import BackgroundTask
from starlette.requests import ClientDisconnect

from .checks import Denied

STREAM_ERRORS = Counter("access_hdfs_stream_errors_total", "Сбои передачи данных HDFS")
FILE_PATH = re.compile(r"/[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)+")


def origin(value):
    url = httpx.URL(value)
    if (url.scheme != "https" or not url.host or url.userinfo
            or url.path != "/" or url.query or url.fragment):
        raise ValueError("ожидается HTTPS origin без пути и credentials")
    return url


def authority(url):
    return url.scheme, url.host, url.port or 443


def valid_path(path):
    if len(path) > 1024 or not FILE_PATH.fullmatch(path):
        raise Denied(400, 4, "недопустимый путь HDFS")


def open_parameters(method, path, params):
    if method != "GET" or params.get("op", "").upper() != "OPEN":
        raise Denied(403, 4, "ожидалась операция GET OPEN")
    valid_path(path)
    query = {"op": "OPEN"}
    seen = set()
    for name, value in params.multi_items():
        if name in seen or name not in {"op", "offset", "length"}:
            raise Denied(400, 4, "неподдерживаемый параметр WebHDFS")
        seen.add(name)
        if name != "op":
            if not re.fullmatch(r"[0-9]{1,19}", value) or int(value) >= 2**63:
                raise Denied(400, 4, "выход параметра WebHDFS за допустимый диапазон")
            query[name] = str(int(value))
    return query


class Spnego:
    """Взаимная аутентификация с HTTP principal NameNode через MIT GSSAPI."""

    def __init__(self, principal, keytab, service_principal):
        import gssapi

        self.api = gssapi
        self.client = gssapi.Name(principal, gssapi.NameType.kerberos_principal)
        self.server = gssapi.Name(service_principal, gssapi.NameType.kerberos_principal)
        self.credential_store = {"client_keytab": keytab, "ccache": "MEMORY:access-service"}
        self.lock = asyncio.Lock()

    def _start(self):
        api = self.api
        credentials = api.Credentials(name=self.client, usage="initiate",
                                      store=self.credential_store)
        context = api.SecurityContext(
            name=self.server, creds=credentials, usage="initiate",
            mech=api.OID.from_int_seq("1.3.6.1.5.5.2"),
            flags=[api.RequirementFlag.mutual_authentication])
        token = context.step()
        if not token:
            raise Denied(503, 6, "не удалось начать Kerberos SPNEGO")
        return context, "Negotiate " + base64.b64encode(token).decode("ascii")

    async def start(self):
        try:
            async with self.lock:
                return await asyncio.to_thread(self._start)
        except self.api.exceptions.GSSError:
            raise Denied(503, 6, "учётные данные Kerberos недоступны") from None

    def finish(self, context, header):
        match = re.fullmatch(r"Negotiate ([A-Za-z0-9+/=]+)", header, re.IGNORECASE)
        try:
            if match and not context.step(base64.b64decode(match[1], validate=True)):
                if (context.complete and self.api.RequirementFlag.mutual_authentication
                        in context.actual_flags):
                    return
        except (binascii.Error, self.api.exceptions.GSSError):
            pass
        raise Denied(503, 6, "не подтверждена Kerberos-идентичность NameNode")


async def close_response(response):
    with anyio.CancelScope(shield=True):
        await response.aclose()


async def stream(response):
    try:
        async for part in response.aiter_raw(chunk_size=64 * 1024):
            yield part
    except httpx.HTTPError:
        STREAM_ERRORS.inc()
        # После отправки заголовков единственный корректный исход — обрыв
        # ответа. Сообщение исключения httpx может содержать URL с токеном.
        raise RuntimeError("поток WebHDFS прерван") from None
    finally:
        await close_response(response)


async def upload_body(source, length):
    size = 0
    async for chunk in source:
        size += len(chunk)
        if size > length:
            raise Denied(400, 6, "размер тела превышает Content-Length")
        if chunk:
            yield chunk
    if size != length:
        raise Denied(400, 6, "размер тела отличается от Content-Length")


class SecureWebHDFS:
    def __init__(self, http, namenode, datanodes, spnego):
        self.http = http
        self.namenode = origin(namenode)
        self.datanodes = {authority(origin(node)) for node in datanodes}
        if not self.datanodes:
            raise ValueError("нужен хотя бы один разрешённый DataNode")
        self.spnego = spnego

    def data_url(self, location, path, op="OPEN"):
        try:
            url = httpx.URL(location)
        except httpx.InvalidURL:
            raise Denied(503, 6, "неверное перенаправление WebHDFS") from None
        expected = {"op", "delegation", "namenoderpcaddress", "buffersize"}
        if op == "OPEN":
            expected.update({"offset", "length"})
        else:
            expected.update({"overwrite", "createparent", "permission", "blocksize", "replication",
                             "unmaskedpermission", "createflag"})
        items = url.params.multi_items()
        if (authority(url) not in self.datanodes or url.userinfo or url.fragment
                or url.raw_path.split(b"?", 1)[0] != path.encode("ascii")
                or len(items) != len(dict(items)) or set(dict(items)) - expected
                or url.params.get("op", "").upper() != op
                or not url.params.get("delegation") or not url.params.get("namenoderpcaddress")):
            raise Denied(503, 6, "отклонено перенаправление WebHDFS")
        if op == "CREATE" and (url.params.get("overwrite") != "false"
                               or url.params.get("createparent") != "false"
                               or url.params.get("permission") not in {"600", "0600"}
                               or url.params.get("createflag") or url.params.get("unmaskedpermission")):
            raise Denied(503, 6, "нарушен контракт безопасной записи WebHDFS")
        return url

    @staticmethod
    def hdfs_error(status):
        if status in {403, 404, 409, 416}:
            raise Denied(status, 6, "запрос отклонён HDFS")
        raise Denied(503, 6, "защищённый WebHDFS недоступен")

    async def namenode_request(self, method, path, query, login):
        context, header = await self.spnego.start()
        nn = self.namenode.copy_with(path=path, params={**query, "doas": login})
        try:
            response = await self.http.send(httpx.Request(
                method, nn, headers={"Authorization": header}),
                stream=True, follow_redirects=False)
        except httpx.HTTPError:
            raise Denied(503, 6, "соединение с WebHDFS недоступно") from None
        try:
            if response.status_code == 401:
                self.hdfs_error(401)
            self.spnego.finish(context, response.headers.get("www-authenticate", ""))
            return response
        except BaseException:
            await close_response(response)
            raise

    async def redirect(self, method, path, query, login):
        response = await self.namenode_request(method, path, query, login)
        try:
            if response.status_code != 307:
                self.hdfs_error(response.status_code)
            return self.data_url(response.headers.get("location", ""), path, query["op"])
        finally:
            await close_response(response)

    async def open(self, path, query, login):
        target = await self.redirect("GET", "/webhdfs/v1" + path, query, login)
        try:
            response = await self.http.send(httpx.Request(
                "GET", target, headers={"Accept-Encoding": "identity"}),
                stream=True, follow_redirects=False)
        except httpx.HTTPError:
            raise Denied(503, 6, "соединение с WebHDFS недоступно") from None
        if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
            await close_response(response)
            self.hdfs_error(response.status_code)
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if "content-length" in response.headers:
            headers["Content-Length"] = response.headers["content-length"]
        return StreamingResponse(stream(response), headers=headers,
                                 media_type="application/octet-stream",
                                 background=BackgroundTask(close_response, response))

    async def mkdir(self, path, login):
        path = "/webhdfs/v1" + path
        stat = await self.namenode_request("GET", path, {"op": "GETFILESTATUS"}, login)
        try:
            if stat.status_code == 200:
                raise Denied(409, 6, "каталог уже существует в HDFS")
            if stat.status_code != 404:
                self.hdfs_error(stat.status_code)
        finally:
            await close_response(stat)
        response = await self.namenode_request("PUT", path, {"op": "MKDIRS", "permission": "750"}, login)
        try:
            if response.status_code != 200:
                self.hdfs_error(response.status_code)
            data = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=1024):
                data.extend(chunk)
                if len(data) > 1024:
                    raise Denied(503, 6, "неожиданный ответ на MKDIRS")
            if json.loads(data) != {"boolean": True}:
                raise Denied(503, 6, "HDFS не подтвердила создание каталога")
        except (ValueError, httpx.HTTPError):
            raise Denied(503, 6, "ответ на MKDIRS недоступен") from None
        finally:
            await close_response(response)

    async def create(self, path, login, source, length):
        query = {"op": "CREATE", "overwrite": "false", "createparent": "false", "permission": "600"}
        target = await self.redirect("PUT", "/webhdfs/v1" + path, query, login)
        try:
            response = await self.http.send(httpx.Request(
                "PUT", target, content=upload_body(source, length),
                headers={"Content-Type": "application/octet-stream", "Content-Length": str(length)}),
                stream=True, follow_redirects=False)
        except (httpx.HTTPError, ClientDisconnect):
            raise Denied(503, 6, "запись в HDFS не подтверждена, путь закрыт") from None
        try:
            if response.status_code != 201:
                self.hdfs_error(response.status_code)
        finally:
            await close_response(response)
