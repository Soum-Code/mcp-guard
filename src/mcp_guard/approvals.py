"""Human approvals bound to one exact call and usable once.

The digest covers agent, server, tool, arguments and policy. A retry is matched by recomputing it, so the
client never supplies an approval ID that could be swapped or forged.
"""

import json
import uuid
from typing import Any

import asyncpg

from . import audit

MAX_SHOWN = 64 * 1024
_REQUEST = """
INSERT INTO approvals(id, digest, agent, server, tool, arguments, expires_at)
VALUES($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))
ON CONFLICT (digest) WHERE status <> 'consumed' DO UPDATE
SET id = EXCLUDED.id, status = 'pending', arguments = EXCLUDED.arguments, created_at = now(), expires_at = EXCLUDED.expires_at
WHERE approvals.expires_at <= now()
"""


def call_digest(agent: str, server: str, tool: str, arguments: dict[str, Any], policy_sha256: str) -> str:
    return audit.digest([agent, server, tool, arguments, policy_sha256])


def reviewable(arguments: dict[str, Any]) -> bool:
    """Whether the approver's page can show the arguments in full. Indenting can turn 1 MB of nesting into 1 GB."""
    size = 0
    for part in json.JSONEncoder(indent=2).iterencode(arguments):
        size += len(part)
        if size > MAX_SHOWN:
            return False
    return True


async def cancel_open(pool: asyncpg.Pool) -> None:
    await pool.execute("UPDATE approvals SET expires_at = now(), arguments = '' WHERE status <> 'consumed' AND expires_at > now()")


async def request(
    pool: asyncpg.Pool, digest: str, agent: str, server: str, tool: str, arguments: dict[str, Any], ttl: int, limit: int
) -> bool:
    """Open an approval for this call unless a live one exists. False if the agent has too many waiting already."""
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(hashtext($1))", agent)  # so parallel calls cannot pass the limit
        await conn.execute("UPDATE approvals SET arguments = '' WHERE arguments <> '' AND expires_at <= now()")
        live = """SELECT count(*) FILTER (WHERE digest = $2) AS same, count(*) FILTER (WHERE status = 'pending') AS waiting
                  FROM approvals WHERE agent = $1 AND status <> 'consumed' AND expires_at > now()"""
        row = await conn.fetchrow(live, agent, digest)
        if not row["same"]:
            if row["waiting"] >= limit:
                return False
            args = audit.canonical(arguments)
            await conn.execute(_REQUEST, uuid.uuid4(), digest, agent, server, tool, args, ttl)
    return True


async def status(pool: asyncpg.Pool, digest: str) -> tuple[str, str]:
    """Return (approval ID, pending | approved | denied | expired) for the open approval of this call.

    The ID is empty if an identical call has just used it.
    """
    row = await pool.fetchrow(
        """SELECT id, CASE WHEN expires_at <= now() THEN 'expired' ELSE status END AS status
           FROM approvals WHERE digest = $1 AND status <> 'consumed'""",
        digest,
    )
    return (str(row["id"]), row["status"]) if row else ("", "expired")


async def consume(pool: asyncpg.Pool, digest: str) -> bool:
    """Spend the approval. Only one of any number of concurrent callers gets True."""
    return bool(
        await pool.fetchval(
            """UPDATE approvals SET status = 'consumed'
               WHERE digest = $1 AND status = 'approved' AND expires_at > now() RETURNING true""",
            digest,
        )
    )


async def pending(pool: asyncpg.Pool) -> list[asyncpg.Record]:
    return await pool.fetch(
        """SELECT id, agent, server, tool, arguments, created_at, expires_at FROM approvals
           WHERE status = 'pending' AND expires_at > now() ORDER BY created_at LIMIT 200"""
    )


async def decide(pool: asyncpg.Pool, audit_key: str, approval_id: uuid.UUID, approve: bool) -> bool:
    """Record a person's decision and its audit row together. False if it is no longer pending."""
    verdict = "approved" if approve else "denied"
    async with pool.acquire() as conn, conn.transaction():
        row = await conn.fetchrow(
            """UPDATE approvals SET status = $2, arguments = ''
               WHERE id = $1 AND status = 'pending' AND expires_at > now()
               RETURNING agent, server, tool, digest""",
            approval_id,
            verdict,
        )
        if row is None:
            return False
        event = {"event": "approval", "decision": verdict, "approval_id": str(approval_id), **dict(row)}
        await audit.append(conn, audit_key, [event])
    return True
