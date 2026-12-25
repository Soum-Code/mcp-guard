"""Tamper-evident audit log: an HMAC hash chain in PostgreSQL.

Each hash covers the previous hash, so editing, deleting or reordering a row breaks every later link.
Whoever holds both the database and the key can still rebuild the chain, and cutting off the newest rows is
only visible when a later hash is known from elsewhere (the proxy also writes each hash to its trace output).
"""

import asyncio
import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime
from typing import Any

import asyncpg

log = logging.getLogger(__name__)
GENESIS = "0" * 64
Head = tuple[int, str]  # sequence number and hash of the newest row
_INSERT = """INSERT INTO audit_log(seq, record, prev_hash, hash)
SELECT * FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[])"""


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def _link(key: str, seq: int, previous: str, record: str) -> str:
    return hmac.new(key.encode(), f"{seq}\n{previous}\n{record}".encode(), hashlib.sha256).hexdigest()


async def append(
    conn: asyncpg.Connection, key: str, events: list[dict[str, Any]], head: Head | None = None
) -> tuple[list[str], Head]:
    """Add events to the chain. Return their hashes and the new head.

    `head` is where the caller believes the chain ends. If another process wrote first, the primary key on seq
    rejects the insert and it is retried from the real head, so the chain cannot fork.
    """
    records = [canonical({"ts": datetime.now(UTC).isoformat(), **event}) for event in events]
    for _ in range(50):
        if head is None:
            row = await conn.fetchrow("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            head = (row["seq"], row["hash"]) if row else (0, GENESIS)
        seqs, previous, hashes = [head[0] + n + 1 for n in range(len(records))], [head[1]], []
        for seq, record in zip(seqs, records, strict=True):
            hashes.append(_link(key, seq, previous[-1], record))
            previous.append(hashes[-1])
        try:
            if conn.is_in_transaction():
                async with conn.transaction():  # a savepoint, so a conflict does not abort the caller's work
                    await conn.execute(_INSERT, seqs, records, previous[:-1], hashes)
            else:
                await conn.execute(_INSERT, seqs, records, previous[:-1], hashes)
            return hashes, (seqs[-1], hashes[-1])
        except asyncpg.UniqueViolationError:
            head = None
    raise asyncpg.SerializationError("the audit chain is too busy")


async def verify(conn: asyncpg.Connection, key: str, expect: str | None = None) -> tuple[int, str]:
    """Check the whole chain. Return (rows, head hash) or raise ValueError naming the first bad row."""
    seq, previous, seen = 0, GENESIS, expect is None
    async with conn.transaction(isolation="repeatable_read", readonly=True):
        async for row in conn.cursor("SELECT seq, record, prev_hash, hash FROM audit_log ORDER BY seq"):
            seq += 1
            good = _link(key, seq, previous, row["record"])
            if row["seq"] != seq or row["prev_hash"] != previous or not hmac.compare_digest(row["hash"], good):
                raise ValueError(f"audit chain is broken at row {seq}")
            previous = row["hash"]
            seen = seen or previous == expect
    if not seen:
        raise ValueError("the expected hash is not in the chain: newer rows were removed or rewritten")
    return seq, previous


class AuditWriter:
    """Commits concurrent events together, so callers share one disk flush instead of queueing for their own."""

    def __init__(self, pool: asyncpg.Pool, key: str) -> None:
        self._pool, self._key = pool, key
        self._head: Head | None = None
        self._queue: asyncio.Queue[tuple[dict[str, Any], asyncio.Future[str]]] = asyncio.Queue()
        self._task = asyncio.create_task(self._run())

    def submit(self, event: dict[str, Any]) -> asyncio.Future[str]:
        """Queue an event. Await the result to know it is durable."""
        future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        future.add_done_callback(_log_failure)
        self._queue.put_nowait((event, future))
        return future

    async def _run(self) -> None:
        while True:
            batch = [await self._queue.get()]
            while not self._queue.empty() and len(batch) < 200:
                batch.append(self._queue.get_nowait())
            try:
                async with self._pool.acquire(timeout=5) as conn:
                    hashes, self._head = await append(conn, self._key, [event for event, _ in batch], self._head)
            except Exception as exc:
                self._head = None  # unknown whether the write landed, so read it again next time
                for _, future in batch:
                    if not future.done():
                        future.set_exception(exc)
            else:
                for (_, future), value in zip(batch, hashes, strict=True):
                    if not future.done():
                        future.set_result(value)
            for _ in batch:
                self._queue.task_done()

    async def close(self) -> None:
        await self._queue.join()
        self._task.cancel()


def _log_failure(future: asyncio.Future[str]) -> None:
    if not future.cancelled() and future.exception():
        log.error("audit write failed: %s", type(future.exception()).__name__)
