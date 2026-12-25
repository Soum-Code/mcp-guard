"""Tool definitions are pinned when first listed, so a server cannot quietly change what a trusted tool says it does."""

import asyncpg

from . import audit

_SEE = """
INSERT INTO tool_pins(server, tool, sha256, definition) SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[])
ON CONFLICT (server, tool) DO UPDATE SET changed = EXCLUDED.sha256, changed_definition = EXCLUDED.definition
WHERE tool_pins.sha256 <> EXCLUDED.sha256 AND tool_pins.changed IS DISTINCT FROM EXCLUDED.sha256
RETURNING tool, changed
"""


async def see(pool: asyncpg.Pool, server: str, tools: list[dict]) -> list[str]:
    """Pin new definitions and flag changed ones. Returns the tools that were newly found to have changed."""
    found: dict[str, list[dict]] = {}
    for tool in tools:
        found.setdefault(tool["name"], []).append(tool)
    names = sorted(found)  # one lock order, so parallel listings cannot deadlock
    # A name listed twice is pinned as a list, so a second definition cannot hide behind the trusted one.
    seen = [found[name][0] if len(found[name]) == 1 else sorted(found[name], key=audit.canonical) for name in names]
    rows = await pool.fetch(_SEE, server, names, [audit.digest(item) for item in seen], [audit.canonical(item) for item in seen])
    return [row["tool"] for row in rows if row["changed"]]


async def changed(pool: asyncpg.Pool) -> set[tuple[str, str]]:
    """Every (server, tool) that is blocked. A tool stays blocked even if its old definition comes back."""
    return {(row["server"], row["tool"]) for row in await pool.fetch("SELECT server, tool FROM tool_pins WHERE changed IS NOT NULL")}


async def compare(conn: asyncpg.Connection, server: str, tool: str) -> asyncpg.Record | None:
    """The trusted and the newest definition of a blocked tool. None if the tool is not blocked."""
    return await conn.fetchrow(
        """SELECT definition, changed, changed_definition FROM tool_pins
           WHERE server = $1 AND tool = $2 AND changed IS NOT NULL""",
        server,
        tool,
    )


async def accept(conn: asyncpg.Connection, server: str, tool: str, sha256: str) -> bool:
    """Trust the definition with this hash. False if it is not the newest one, so nobody accepts what they did not read."""
    return bool(
        await conn.fetchval(
            """UPDATE tool_pins SET sha256 = changed, definition = changed_definition, changed = NULL, changed_definition = NULL
               WHERE server = $1 AND tool = $2 AND changed = $3 RETURNING true""",
            server,
            tool,
            sha256,
        )
    )
