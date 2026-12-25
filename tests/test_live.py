"""End to end against the running containers, using the official MCP client."""

import asyncio
import os

import httpx
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from redis.asyncio import Redis

from mcp_guard.config import Settings
from mcp_guard.identity import TokenService
from mcp_guard.policy import Policy

pytestmark = [
    pytest.mark.anyio,
    pytest.mark.skipif("GUARD_LIVE_PROXY" not in os.environ, reason="needs the Docker Compose stack"),
]


async def live_token(agent: str) -> str:
    settings = Settings.from_env()
    async with Redis.from_url(settings.redis_url, decode_responses=True) as redis:
        policy = Policy.load(settings.policy_file)
        return (await TokenService(redis, settings.jwt_secret, policy).issue(agent, ttl_seconds=300))[0]


async def approve_next(arguments: str) -> None:
    async with httpx.AsyncClient(
        base_url=os.environ["GUARD_LIVE_ADMIN"], auth=("admin", os.environ["GUARD_ADMIN_PASSWORD"])
    ) as admin:
        while True:
            for item in (await admin.get("/approvals")).json():
                if item["arguments"] == arguments:
                    assert (await admin.post(f"/approvals/{item['id']}/approve")).status_code == 303
                    return
            await asyncio.sleep(0.2)


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy", "auto"])
async def test_official_client_through_the_running_proxy(mode):
    headers = {"Authorization": f"Bearer {await live_token('operator')}"}
    async with httpx2.AsyncClient(headers=headers, timeout=60) as http:
        transport = streamable_http_client(f"{os.environ['GUARD_LIVE_PROXY']}/mcp/demo", http_client=http)
        async with Client(transport, mode=mode) as client:
            tools = [tool.name for tool in (await client.list_tools()).tools]
            assert tools == ["read_note", "write_note", "delete_note", "transfer_funds"]
            assert "Hello" in (await client.call_tool("read_note", {"name": "welcome"})).content[0].text
            assert (await client.call_tool("transfer_funds", {"to": "bob", "amount": 5000})).is_error

            name = f"live-{mode}"
            await client.call_tool("write_note", {"name": name, "text": "x"})
            approver = asyncio.create_task(approve_next(f'{{"name":"{name}"}}'))
            async with asyncio.timeout(30):
                result = await client.call_tool("delete_note", {"name": name})
                await approver
            assert result.content[0].text == "deleted"
