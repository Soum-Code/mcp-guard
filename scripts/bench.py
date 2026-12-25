"""Measure what the proxy adds to a tool call, compared with calling the mock MCP server directly.

Direct and proxied calls alternate, so background load affects both. Every proxied call includes token,
policy and durable audit work. Overhead is the proxied percentile minus the median direct call.
"""

import asyncio
import json
import os
import sys
import time

import aiohttp
from redis.asyncio import Redis

from mcp_guard.config import Settings
from mcp_guard.identity import TokenService
from mcp_guard.policy import Policy
from mcp_guard.rpc import META_VERSION, MODERN

LIMIT_MS = 8.0
CALLS = 4000
HEADERS = {"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/call", "Mcp-Name": "read_note"}
PARAMS = {"name": "read_note", "arguments": {"name": "welcome"}, "_meta": {META_VERSION: MODERN}}
BODY = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": PARAMS})


def percentile(values: list[float], share: float) -> float:
    return sorted(values)[int(len(values) * share)]


async def timed(client: aiohttp.ClientSession, url: str, credential: str) -> float:
    started = time.perf_counter()
    async with client.post(url, data=BODY, headers=HEADERS | {"Authorization": f"Bearer {credential}"}) as response:
        raw = await response.read()
    elapsed = (time.perf_counter() - started) * 1000
    if response.status != 200 or json.loads(raw)["result"]["isError"]:
        sys.exit(f"unexpected reply from {url}: {raw[:300]!r}")
    return elapsed


async def run(client: aiohttp.ClientSession, token: str, workers: int, calls: int) -> float:
    direct: list[float] = []
    proxied: list[float] = []

    async def worker() -> None:
        for _ in range(calls // workers):
            direct.append(await timed(client, os.environ["GUARD_LIVE_UPSTREAM"], os.environ["DEMO_UPSTREAM_KEY"]))
            proxied.append(await timed(client, f"{os.environ['GUARD_LIVE_PROXY']}/mcp/demo", token))

    await asyncio.gather(*(worker() for _ in range(workers)))
    base = percentile(direct, 0.5)
    cells = [f"{percentile(proxied, share) - base:6.2f}" for share in (0.5, 0.95, 0.99)]
    print(f"{workers:>7}  {len(proxied):>5}  {base:>10.2f}  {'  '.join(cells)}")
    return percentile(proxied, 0.95) - base


async def main() -> None:
    settings = Settings.from_env()
    async with Redis.from_url(settings.redis_url, decode_responses=True) as redis, aiohttp.ClientSession() as client:
        policy = Policy.load(settings.policy_file)
        token, _ = await TokenService(redis, settings.jwt_secret, policy).issue("operator", ttl_seconds=600)
        for _ in range(200):
            await timed(client, f"{os.environ['GUARD_LIVE_PROXY']}/mcp/demo", token)
        print("clients  calls  direct p50  overhead p50 / p95 / p99 (ms)")
        single = await run(client, token, 1, CALLS)
        await run(client, token, 10, CALLS)
    print(f"{'PASS' if single < LIMIT_MS else 'FAIL'}: one client, p95 overhead {single:.2f} ms, limit {LIMIT_MS} ms")
    sys.exit(single >= LIMIT_MS)


asyncio.run(main())
