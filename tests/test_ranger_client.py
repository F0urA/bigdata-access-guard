"""Ranger conditional requests must accept the normal 304 response."""
import asyncio
import httpx
from common.ranger import RangerAdmin


def test_unchanged_policies_are_not_an_error():
    async def check():
        def handler(request):
            assert request.url.params["lastKnownVersion"] == "7"
            return httpx.Response(304, request=request)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = RangerAdmin(http, "http://ranger", "hadoopdev", "admin", "pw", "guard")
            assert await client.download(7) is None
    asyncio.run(check())
