import asyncio

import asyncpg
import pytest

from mcp_guard import audit

pytestmark = pytest.mark.anyio


async def fill(guard, count=6):
    token = await guard.token()
    await asyncio.gather(*(guard.call(token, "read_note", {"name": "welcome"}) for _ in range(count)))
    await guard.records("decision")


async def test_chain_verifies_under_concurrency(guard):
    await fill(guard, 40)
    rows, head = await audit.verify(guard.owner, guard.settings.audit_key)
    assert rows == 80  # one decision and one outcome per call
    assert await audit.verify(guard.owner, guard.settings.audit_key, head) == (rows, head)


@pytest.mark.parametrize(
    "tamper",
    [
        "UPDATE audit_log SET record = replace(record, 'allow', 'deny ') WHERE seq = 2 OR seq = 3 OR seq = 1",
        "DELETE FROM audit_log WHERE seq = 3",
        "DELETE FROM audit_log WHERE seq = 1",
        "UPDATE audit_log SET seq = CASE seq WHEN 2 THEN -3 ELSE -2 END WHERE seq IN (2, 3); UPDATE audit_log SET seq = -seq WHERE seq < 0",
    ],
)
async def test_tampering_is_detected(guard, tamper):
    await fill(guard)
    await guard.owner.execute(tamper)
    with pytest.raises(ValueError, match="broken at row"):
        await audit.verify(guard.owner, guard.settings.audit_key)


async def test_wrong_key_fails(guard):
    await fill(guard)
    with pytest.raises(ValueError):
        await audit.verify(guard.owner, "another-key-that-is-long-enough-0123456")


async def test_truncation_needs_a_known_hash(guard):
    await fill(guard)
    _, head = await audit.verify(guard.owner, guard.settings.audit_key)
    await guard.owner.execute("DELETE FROM audit_log WHERE seq > 4")
    await audit.verify(guard.owner, guard.settings.audit_key)  # not visible from inside the database
    with pytest.raises(ValueError, match="removed or rewritten"):
        await audit.verify(guard.owner, guard.settings.audit_key, head)


@pytest.mark.parametrize("sql", ["UPDATE audit_log SET record = ''", "DELETE FROM audit_log", "TRUNCATE audit_log", "DROP TABLE audit_log"])
async def test_application_role_cannot_rewrite_history(guard, sql):
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await guard.pool.execute(sql)


async def test_two_writers_share_one_chain(guard):
    """The approver's service writes to the same chain, so the proxy's remembered head can be out of date."""
    await fill(guard, 2)
    async with guard.pool.acquire() as conn, conn.transaction():
        await audit.append(conn, guard.settings.audit_key, [{"event": "other"}])
    other = audit.AuditWriter(guard.pool, guard.settings.audit_key)
    mine = guard.app.state.guard.audit
    await asyncio.gather(*(writer.submit({"event": "race"}) for _ in range(30) for writer in (mine, other)))
    await other.close()
    rows, _ = await audit.verify(guard.owner, guard.settings.audit_key)
    assert rows == 4 + 1 + 60
