"""Tool definitions are pinned when first listed, so a server cannot quietly change what a trusted tool says it does."""

import asyncpg

from . import audit

_SEE = """
INSERT INTO tool_pins(server, tool, sha256) SELECT $1, * FROM unnest($2::text[], $3::text[])
ON CONFLICT (server, tool) DO UPDATE SET changed = EXCLUDED.sha256
WHERE tool_pins.sha256 <> EXCLUDED.sha256 AND tool_pins.changed IS DISTINCT FROM EXCLUDED.sha256
RETURNING tool, sha256, changed
"""


async def see(pool: asyncpg.Pool, server: str, tools: list[dict]) -> list[str]:
    """Pin new definitions and flag changed ones. Returns the tools that were newly found to have changed."""
    found: dict[str, list[str]] = {}
    for tool in tools:
        found.setdefault(tool["name"], []).append(audit.digest(tool))
    names = sorted(found)  # one lock order, so parallel listings cannot deadlock
    # A name listed twice hashes to something new, so a second definition cannot hide behind the pinned one.
    hashes = [found[name][0] if len(found[name]) == 1 else audit.digest(sorted(found[name])) for name in names]
    rows = await pool.fetch(_SEE, server, names, hashes)
    return [row["tool"] for row in rows if row["changed"]]


async def changed(pool: asyncpg.Pool) -> set[tuple[str, str]]:
    """Every (server, tool) that is blocked. A tool stays blocked even if its old definition comes back."""
    return {(row["server"], row["tool"]) for row in await pool.fetch("SELECT server, tool FROM tool_pins WHERE changed IS NOT NULL")}


async def accept(conn: asyncpg.Connection, server: str, tool: str) -> str | None:
    """Trust the newest definition seen. Returns its hash, or None if the tool was not blocked."""
    return await conn.fetchval(
        """UPDATE tool_pins SET sha256 = changed, changed = NULL
           WHERE server = $1 AND tool = $2 AND changed IS NOT NULL RETURNING sha256""",
        server,
        tool,
    )
