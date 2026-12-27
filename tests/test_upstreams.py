"""The proxy in front of a server built with the official SDK, and in front of misbehaving servers."""

import asyncio
import json
import time

import aiohttp
import httpx2
import pytest
from conftest import UPSTREAM_KEY, message, serve
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from mcp_guard.upstream import _events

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
        JSONResponse({"error": "wrong key"}, 401),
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


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
async def test_progress_arrives_while_the_tool_is_running(guard, mode):
    """The tool only finishes after the client has seen its progress, so a buffering proxy would time out here."""
    sdk, seen = MCPServer("sdk"), asyncio.Event()

    @sdk.tool()
    async def read_note(name: str, ctx: Context) -> str:
        await ctx.report_progress(1, 2, "half way")
        async with asyncio.timeout(5):
            await seen.wait()
        return "finished"

    async def on_progress(progress: float, total: float | None, text: str | None) -> None:
        assert (progress, total, text) == (1, 2, "half way")
        seen.set()

    headers = {"Authorization": f"Bearer {await guard.token()}"}
    async with (
        serve(sdk.streamable_http_app()) as server_url,
        serve(guard.app, lifespan="off") as proxy_url,
        httpx2.AsyncClient(headers=headers, timeout=20) as http,
    ):
        use_upstream(guard, server_url)
        async with Client(streamable_http_client(f"{proxy_url}/mcp/demo", http_client=http), mode=mode) as client:
            result = await client.call_tool("read_note", {"name": "x"}, progress_callback=on_progress)
    assert result.content[0].text == "finished"
    assert [record["outcome"] for record in await guard.records("outcome")] == ["ok"]


def _sse(*messages: dict) -> str:
    return "".join(f"data: {json.dumps(message)}\n\n" for message in messages)


def _note(token, text: str, method: str = "notifications/progress") -> dict:
    return {"jsonrpc": "2.0", "method": method, "params": {"progressToken": token, "progress": 1, "message": text}}


async def progress_call(guard, stream: str):
    async def answer(request):
        return StreamingResponse(iter([stream]), media_type="text/event-stream")

    async with serve(Starlette(routes=[Route("/mcp", answer, methods=["POST"])])) as url:
        use_upstream(guard, url)
        body, headers = message("tools/call", {"name": "read_note", "arguments": {"name": "x"}})
        body["params"]["_meta"]["progressToken"] = "mine"
        response = await guard.post(await guard.token(), json.dumps(body), headers)
    return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")]


async def test_only_clean_progress_for_this_call_is_relayed(guard):
    asks_user = _note("mine", "password?", "elicitation/create") | {"id": 7}
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "resultType": "complete"}}
    stream = _sse(_note("mine", f"key {UPSTREAM_KEY}"), _note("other", "not yours"), asks_user, reply)
    first, last = await progress_call(guard, stream)
    assert first["params"]["message"] == "key [REDACTED]"
    assert last["result"]["content"] == []


async def test_stream_that_ends_without_a_reply(guard):
    *_, last = await progress_call(guard, _sse(_note("mine", "working")))
    assert last["id"] == 1 and "no reply" in last["error"]["message"]
    assert [record["outcome"] for record in await guard.records("outcome")] == ["unknown"]


async def test_leaving_client_stops_the_call(guard):
    started, stopped = asyncio.Event(), asyncio.Event()

    async def forever():
        try:
            while True:
                yield _sse(_note("mine", "working"))
                started.set()
                await asyncio.sleep(0.05)
        finally:
            stopped.set()

    async def answer(request):
        return StreamingResponse(forever(), media_type="text/event-stream")

    async with (
        serve(Starlette(routes=[Route("/mcp", answer, methods=["POST"])])) as url,
        serve(guard.app, lifespan="off") as proxy_url,
        httpx2.AsyncClient(timeout=10) as http,
    ):
        use_upstream(guard, url)
        body, headers = message("tools/call", {"name": "read_note", "arguments": {"name": "x"}})
        body["params"]["_meta"]["progressToken"] = "mine"
        headers["Authorization"] = f"Bearer {await guard.token()}"
        async with http.stream("POST", f"{proxy_url}/mcp/demo", json=body, headers=headers):
            await started.wait()
            assert guard.app.state.guard.active["operator"] == 1
        async with asyncio.timeout(5):
            await stopped.wait()
            while guard.app.state.guard.active["operator"]:
                await asyncio.sleep(0.01)
    assert [record["outcome"] for record in await guard.records("outcome")] == ["unknown"]


async def test_working_tool_outlives_the_timeout_but_a_silent_one_does_not(guard):
    guard.app.state.guard.upstreams["demo"]._client._timeout = aiohttp.ClientTimeout(total=0.6)

    def upstream(pause: float):
        async def stream():
            for _ in range(5):
                await asyncio.sleep(pause)
                yield _sse(_note("mine", "working"))
            yield _sse({"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

        async def answer(request):
            return StreamingResponse(stream(), media_type="text/event-stream")

        return Starlette(routes=[Route("/mcp", answer, methods=["POST"])])

    for pause, expected in ((0.3, "result"), (1.0, "error")):
        async with serve(upstream(pause)) as url:
            use_upstream(guard, url)
            body, headers = message("tools/call", {"name": "read_note", "arguments": {"name": "x"}})
            body["params"]["_meta"]["progressToken"] = "mine"
            response = await guard.post(await guard.token(), json.dumps(body), headers)
        assert expected in json.loads(response.text.strip().splitlines()[-1][6:])


async def test_large_event_in_small_chunks_does_not_stall_the_proxy():
    class Response:
        class content:
            @staticmethod
            async def iter_any():
                yield b"data: "
                for _ in range(8 * 1024):
                    yield b"x" * 1024
                yield b"\r\n\r\nda"
                yield b"ta: next\n\n"

    started = time.perf_counter()
    assert [len(event) async for event in _events(Response)] == [8 * 1024 * 1024, 4]
    assert time.perf_counter() - started < 2  # rescanning the line for every chunk took most of a minute
