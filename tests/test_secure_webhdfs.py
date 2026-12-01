"""Проверки контракта защищённого клиента на синтетических ответах HTTP."""
import httpx
import jwt
import pytest
from starlette.datastructures import QueryParams

from access_service.app.checks import Denied, verify_token
from access_service.app.secure_hdfs import SecureWebHDFS, open_parameters, upload_body
from conftest import AUDIENCE, ISSUER, KEYS, run


PATH = "/data/marts/sales/report.parquet"
NN = "https://namenode.lab.test:9871"
DN = "https://datanode.lab.test:9865"


class Handshake:
    async def start(self):
        return object(), "Negotiate test"

    def finish(self, context, header):
        assert header == "Negotiate reply"


class FileBytes(httpx.AsyncByteStream):
    def __init__(self):
        self.started = False
        self.closed = False

    async def __aiter__(self):
        self.started = True
        yield b"a" * 65536
        yield b"b"

    async def aclose(self):
        self.closed = True


def test_open_returns_stream_and_closes_upstream():
    async def scenario():
        data = FileBytes()

        async def handler(request):
            if request.url.host == "namenode.lab.test":
                assert dict(request.url.params) == {"op": "OPEN", "doas": "petrov"}
                assert request.headers["authorization"] == "Negotiate test"
                return httpx.Response(307, headers={
                    "www-authenticate": "Negotiate reply",
                    "set-cookie": "hadoop.auth=example",
                    "location": DN + "/webhdfs/v1" + PATH +
                    "?op=OPEN&delegation=synthetic&namenoderpcaddress=nn%3A8020",
                })
            assert request.url.host == "datanode.lab.test"
            assert "authorization" not in request.headers and "cookie" not in request.headers
            return httpx.Response(200, stream=data, headers={"content-length": "65537"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = SecureWebHDFS(http, NN, [DN], Handshake())
            result = await client.open(PATH, {"op": "OPEN"}, "petrov")
            assert not data.started
            assert result.headers["content-length"] == "65537"
            chunks = [chunk async for chunk in result.body_iterator]
            assert [len(chunk) for chunk in chunks] == [65536, 1]
            assert data.closed
    run(scenario())


@pytest.mark.parametrize("params", ["op=OPEN&offset=-1", "op=OPEN&offset=1&offset=2",
                                   "op=OPEN&length=9223372036854775808", "op=OPEN&doas=other"])
def test_open_parameters_fail_closed(params):
    with pytest.raises(Denied) as denied:
        open_parameters("GET", PATH, QueryParams(params))
    assert denied.value.status == 400


def test_token_without_exp_is_denied():
    claims = jwt.decode(KEYS.token("petrov"), options={"verify_signature": False})
    del claims["exp"]
    token = jwt.encode(claims, KEYS.private, algorithm="RS256")
    with pytest.raises(Denied) as denied:
        verify_token(token, KEYS, ISSUER, AUDIENCE)
    assert denied.value.status == 401


def test_create_sends_body_only_to_authorized_datanode():
    async def scenario():
        parts = [b"a" * 65536, b"bc"]

        async def payload():
            for part in parts:
                yield part

        async def handler(request):
            assert request.method == "PUT"
            if request.url.host == "namenode.lab.test":
                assert await request.aread() == b""
                assert request.url.params["doas"] == "sidorova"
                return httpx.Response(307, headers={
                    "www-authenticate": "Negotiate reply",
                    "set-cookie": "hadoop.auth=example",
                    "location": DN + "/webhdfs/v1" + PATH +
                    "?op=CREATE&delegation=synthetic&namenoderpcaddress=nn%3A8020"
                    "&overwrite=false&createparent=false&permission=600",
                })
            assert request.url.host == "datanode.lab.test"
            assert "authorization" not in request.headers and "cookie" not in request.headers
            assert request.headers["content-length"] == "65538"
            assert await request.aread() == b"".join(parts)
            return httpx.Response(201)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await SecureWebHDFS(http, NN, [DN], Handshake()).create(PATH, "sidorova", payload(), 65538)
    run(scenario())


@pytest.mark.parametrize("size", [0, 3])
def test_upload_requires_exact_length(size):
    async def scenario():
        async def source():
            yield b"ab"
        with pytest.raises(Denied) as denied:
            _ = [part async for part in upload_body(source(), size)]
        assert denied.value.status == 400
    run(scenario())
