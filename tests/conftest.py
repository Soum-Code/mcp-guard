"""Runs the real proxy against real PostgreSQL and Redis, with the MCP server in-process so calls can be counted."""

import asyncio
import json
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from redis.asyncio import Redis
from starlette.applications import Starlette

from mcp_guard import mock_server, proxy
from mcp_guard.config import Settings
from mcp_guard.identity import TokenService
from mcp_guard.policy import Policy
from mcp_guard.rpc import META_VERSION, MODERN

UPSTREAM_KEY = "canary-upstream-key-7f3a"
POLICY_TEXT = (Path(__file__).parent.parent / "config" / "policy.yaml").read_text(encoding="utf-8")
POLICY_TEXT += '\n  - {server: demo, tool: leak_key, scope: "demo:read", action: allow}\n'


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@asynccontextmanager
async def serve(app: Any, lifespan: str = "auto"):
    """Run an ASGI app on a free local port and yield its base URL."""
    server = uvicorn.Server(uvicorn.Config(app, port=0, lifespan=lifespan, log_level="warning", access_log=False))
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        await task


@dataclass
class Harness:
    app: FastAPI
    client: httpx.AsyncClient
    mock: Starlette
    settings: Settings
    tokens: TokenService
    owner: asyncpg.Connection
    redis: Redis
    spans: InMemorySpanExporter

    @property
    def pool(self) -> asyncpg.Pool:
        return self.app.state.guard.pool

    @property
    def calls(self) -> list:
        """Every tool call that reached the MCP server."""
        return self.mock.state.calls

    async def token(self, agent: str = "operator", **kwargs: Any) -> str:
        return (await self.tokens.issue(agent, **kwargs))[0]

    async def post(self, token: str, raw: bytes | str, headers: dict[str, str] | None = None) -> httpx.Response:
        base = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        return await self.client.post("/mcp/demo", content=raw, headers=base | (headers or {}))

    async def call(self, token: str, tool: str, args: dict, *, modern: bool = True, **extra: Any) -> httpx.Response:
        body, headers = message("tools/call", {"name": tool, "arguments": args, **extra}, modern=modern)
        return await self.post(token, json.dumps(body), headers)

    async def records(self, event: str) -> list[dict]:
        await self.app.state.guard.audit._queue.join()
        rows = await self.owner.fetch("SELECT record FROM audit_log ORDER BY seq")
        return [record for row in rows if (record := json.loads(row["record"]))["event"] == event]


def message(method: str, params: dict | None = None, *, modern: bool = True, id: Any = 1) -> tuple[dict, dict]:
    params = dict(params or {})
    headers = {"MCP-Protocol-Version": MODERN if modern else "2025-11-25"}
    if modern:
        params["_meta"] = {META_VERSION: MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
        headers["Mcp-Method"] = method
        if method == "tools/call":
            headers["Mcp-Name"] = params["name"]
    return {"jsonrpc": "2.0", "id": id, "method": method, "params": params}, headers


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_url=os.environ["GUARD_TEST_DATABASE_URL"],
        redis_url=os.environ["GUARD_TEST_REDIS_URL"],
        jwt_secret="test-jwt-secret-that-is-long-enough-0123",
        audit_key="test-audit-key-that-is-long-enough-01234",
        approval_wait_seconds=0,
        approval_ttl_seconds=60,
    )


@pytest.fixture
async def guard(anyio_backend: str, settings: Settings, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DEMO_UPSTREAM_KEY", UPSTREAM_KEY)
    owner = await asyncpg.connect(os.environ["GUARD_TEST_OWNER_URL"])
    await owner.execute("TRUNCATE audit_log, approvals, tool_pins")
    mock = mock_server.create_app(UPSTREAM_KEY)
    spans = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(spans))
    async with serve(mock) as url:
        policy = Policy(POLICY_TEXT.replace("http://mock-mcp:9000", url))
        app = proxy.create_app(settings, policy, provider)
        async with (
            Redis.from_url(settings.redis_url, decode_responses=True) as redis,
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://localhost") as client,
        ):
            await redis.flushdb()
            tokens = TokenService(redis, settings.jwt_secret, policy)
            yield Harness(app, client, mock, settings, tokens, owner, redis, spans)
    await owner.close()
