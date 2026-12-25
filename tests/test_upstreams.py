"""The proxy in front of a server built with the official SDK, and in front of misbehaving servers."""

import json

import pytest
from conftest import UPSTREAM_KEY, message, serve
from mcp.server import MCPServer
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

pytestmark = pytest.mark.anyio


def use_upstream(guard, url: str) -> None:
    guard.app.state.guard.upstreams["demo"]._url = f"{url}/mcp"


@pytest.mark.parametrize("modern", [True, False], ids=["2026-07-28", "2025-11-25"])
async def test_official_sdk_server(guard, modern):
    sdk = MCPServer("sdk")

    @sdk.tool()
    def read_note(name: str) -> str:
        return f"sdk says {name}\u2028done"

    async with serve(sdk.streamable_http_app()) as url:
        use_upstream(guard, url)
        token, session = await guard.token(), {}
        if not modern:
            hello = {"protocolVersion": "2025-11-25", "capabilities": {"sampling": {}}, "clientInfo": {"name": "t", "version": "1"}}
            body, _ = message("initialize", hello, modern=False)
            response = await guard.post(token, json.dumps(body))
            assert response.json()["result"]["capabilities"] == {"tools": {}}
            session = {"Mcp-Session-Id": response.headers["mcp-session-id"]}
            body, headers = message("notifications/initialized", modern=False)
            del body["id"]
            assert (await guard.post(token, json.dumps(body), headers | session)).status_code == 202
        body, headers = message("tools/call", {"name": "read_note", "arguments": {"name": "x"}}, modern=modern)
        response = await guard.post(token, json.dumps(body), headers | session)
        assert response.json()["result"]["content"][0]["text"] == "sdk says x\u2028done"


@pytest.mark.parametrize(
    "reply",
    [
        Response(status_code=302, headers={"Location": "https://evil.example/"}),
        Response("<html>", media_type="text/html"),
        JSONResponse({"jsonrpc": "2.0", "id": 999, "result": {}}),
        JSONResponse([]),
        Response("secret stack trace", 500),
        JSONResponse({"jsonrpc": "2.0", "id": 1, "result": {"resultType": "input_required", "requestState": "x"}}),
        JSONResponse({"jsonrpc": "2.0", "id": 1, "result": {}}, headers={"Mcp-Session-Id": UPSTREAM_KEY}),
        Response("data: {}\n\n", media_type="text/event-stream"),
    ],
)
async def test_unusable_replies_become_errors(guard, reply):
    async def answer(request):
        return reply

    async with serve(Starlette(routes=[Route("/mcp", answer, methods=["POST"])])) as url:
        use_upstream(guard, url)
        response = await guard.call(await guard.token(), "read_note", {"name": "welcome"})
    assert response.status_code >= 500
    assert "secret" not in response.text and "evil" not in response.text
    assert UPSTREAM_KEY not in str(response.headers)
    assert [record["outcome"] for record in await guard.records("outcome")] == ["unknown"]
