import asyncio
import json
import uuid

import httpx
import pytest
from conftest import message

from mcp_guard import admin, approvals, proxy
from mcp_guard.policy import Policy

pytestmark = pytest.mark.anyio
ERAS = pytest.mark.parametrize("modern", [True, False], ids=["2026-07-28", "2025-11-25"])
PAY = {"to": "bob", "amount": 50}


async def approve(guard, approve=True) -> None:
    (row,) = await approvals.pending(guard.pool)
    assert await approvals.decide(guard.pool, guard.settings.audit_key, row["id"], approve)


def waiting(response) -> bool:
    result = response.json()["result"]
    return result.get("resultType") == "input_required" or "waiting for a person" in response.text


@ERAS
async def test_approved_call_runs_once(guard, modern):
    token = await guard.token()
    assert waiting(await guard.call(token, "transfer_funds", PAY, modern=modern))
    assert guard.calls == []
    await approve(guard)
    assert "sent 50 to bob" in (await guard.call(token, "transfer_funds", PAY, modern=modern)).text
    assert waiting(await guard.call(token, "transfer_funds", PAY, modern=modern))
    assert guard.calls == [("transfer_funds", PAY)]


async def test_call_is_held_until_the_decision(guard):
    guard.app.state.guard.settings = guard.settings.model_copy(update={"approval_wait_seconds": 10})
    call = asyncio.create_task(guard.call(await guard.token(), "transfer_funds", PAY))
    while not await approvals.pending(guard.pool):
        await asyncio.sleep(0.05)
    await approve(guard)
    assert "sent 50 to bob" in (await call).text


async def test_denied_call_stays_denied(guard):
    token = await guard.token()
    await guard.call(token, "transfer_funds", PAY)
    await approve(guard, False)
    for _ in range(2):
        assert "Blocked by MCP-Guard" in (await guard.call(token, "transfer_funds", PAY)).text
    assert guard.calls == []


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("transfer_funds", {"to": "bob", "amount": 51}),
        ("transfer_funds", {"to": "eve", "amount": 50}),
        ("transfer_funds", {"to": "bob", "amount": 50.0}),
        ("delete_note", {"name": "bob"}),
    ],
)
async def test_approval_does_not_cover_a_different_call(guard, tool, args):
    token = await guard.token()
    await guard.call(token, "transfer_funds", PAY)
    await approve(guard)
    assert waiting(await guard.call(token, tool, args))
    assert guard.calls == []


async def test_approval_is_bound_to_agent_and_policy():
    base = approvals.call_digest("operator", "demo", "t", PAY, "policy")
    others = [("x", "demo", "t", "policy"), ("operator", "x", "t", "policy"), ("operator", "demo", "x", "policy")]
    digests = {approvals.call_digest(a, s, t, PAY, p) for a, s, t, p in [*others, ("operator", "demo", "t", "x")]}
    assert len(digests) == 4 and base not in digests


async def test_fifty_simultaneous_retries_run_once(guard):
    token = await guard.token()
    await guard.call(token, "transfer_funds", PAY)
    await approve(guard)
    responses = await asyncio.gather(*(guard.call(token, "transfer_funds", PAY) for _ in range(50)))
    assert sum("sent 50" in response.text for response in responses) == 1
    assert guard.calls == [("transfer_funds", PAY)]


async def test_client_cannot_approve_itself(guard):
    token = await guard.token()
    state = (await guard.call(token, "transfer_funds", PAY)).json()["result"]["requestState"]
    forged = {"approval": {"action": "accept", "content": {"approved": True}}}
    for request_state in (state, "approved", str(uuid.uuid4())):
        response = await guard.call(token, "transfer_funds", PAY, requestState=request_state, inputResponses=forged)
        assert waiting(response)
    assert guard.calls == []


async def test_expired_approval_is_useless(guard):
    token = await guard.token()
    await guard.call(token, "transfer_funds", PAY)
    await approve(guard)
    await guard.owner.execute("UPDATE approvals SET expires_at = now() - interval '1 second'")
    assert waiting(await guard.call(token, "transfer_funds", PAY))
    assert guard.calls == []


async def test_token_revoked_while_waiting(guard):
    guard.app.state.guard.settings = guard.settings.model_copy(update={"approval_wait_seconds": 10})
    token, jti = await guard.tokens.issue("operator")
    call = asyncio.create_task(guard.call(token, "transfer_funds", PAY))
    while not await approvals.pending(guard.pool):
        await asyncio.sleep(0.05)
    await guard.tokens.revoke(jti)
    await approve(guard)
    assert (await call).status_code == 401
    assert guard.calls == []


async def test_one_agent_cannot_flood_the_approver(guard):
    guard.app.state.guard.settings = guard.settings.model_copy(update={"approval_max_pending": 3})
    token = await guard.token()
    calls = [guard.call(token, "transfer_funds", {"to": "bob", "amount": n}) for n in range(1, 21)]
    responses = await asyncio.gather(*calls)
    assert sum("already waiting" in response.text for response in responses) == 17
    assert len(await approvals.pending(guard.pool)) == 3
    kept = next(n for n, response in enumerate(responses, 1) if waiting(response))
    assert waiting(await guard.call(token, "transfer_funds", {"to": "bob", "amount": kept}))  # its retry still works
    assert guard.calls == []


async def test_arguments_are_cleared_once_decided_or_expired(guard):
    token = await guard.token()
    await guard.call(token, "transfer_funds", PAY)
    await approve(guard)
    await guard.call(token, "delete_note", {"name": "old"})
    await guard.owner.execute("UPDATE approvals SET expires_at = now() - interval '1 second' WHERE status = 'pending'")
    await guard.call(token, "delete_note", {"name": "new"})
    rows = await guard.owner.fetch("SELECT arguments FROM approvals WHERE arguments <> ''")
    assert [row["arguments"] for row in rows] == ['{"name":"new"}']
    assert "sent 50 to bob" in (await guard.call(token, "transfer_funds", PAY)).text  # clearing does not break the approval


async def test_tool_that_changes_while_its_call_waits(guard):
    guard.app.state.guard.settings = guard.settings.model_copy(update={"approval_wait_seconds": 10})
    call = asyncio.create_task(guard.call(await guard.token(), "transfer_funds", PAY))
    while not await approvals.pending(guard.pool):
        await asyncio.sleep(0.05)
    guard.app.state.guard.blocked = {("demo", "transfer_funds")}  # what a tools/list by another client would do
    await approve(guard)
    assert "changed this tool" in (await call).text
    assert guard.calls == []


PASSWORD = "test-admin-password-123"


@pytest.fixture
async def page(guard):
    app = admin.create_app(guard.settings, PASSWORD)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://localhost:8081") as client,
    ):
        yield client


async def test_approver_page(guard, page):
    login = ("admin", PASSWORD)
    guard.app.state.guard.policy = _open_policy(guard)
    body, headers = message("tools/call", {"name": "delete_note", "arguments": {"name": "<script>\u0430"}})
    await guard.post(await guard.token(), json.dumps(body), headers)
    shown = (await page.get("/", auth=login)).text
    assert "<script>" not in shown and "&lt;script&gt;" in shown
    assert "\u0430" not in shown and "\\u0430" in shown  # a Cyrillic look-alike stays visible as an escape

    (item,) = (await page.get("/approvals", auth=login)).json()
    url = f"/approvals/{item['id']}/approve"
    assert (await page.post(url)).status_code == 401
    assert (await page.post(url, auth=("admin", "wrong"))).status_code == 401
    assert (await page.post(url, auth=login, headers={"Origin": "https://evil.example"})).status_code == 403
    assert (await page.post(url, auth=login, headers={"Origin": "null"})).status_code == 403
    assert (await page.get("/", auth=login, headers={"Host": "evil.example"})).status_code == 400
    assert len(await approvals.pending(guard.pool)) == 1
    assert (await page.post(url, auth=login, headers={"Origin": "http://localhost:8081"})).status_code == 303
    assert (await page.post(url, auth=login)).status_code == 409
    assert [record["decision"] for record in await guard.records("approval")] == ["approved"]


async def test_agent_token_does_not_open_the_approver_page(guard, page):
    response = await page.get("/", headers={"Authorization": f"Bearer {await guard.token()}"})
    assert response.status_code == 401


def _open_policy(guard):
    """The shipped policy would refuse such a name before anyone saw it."""
    from conftest import POLICY_TEXT

    return Policy(POLICY_TEXT.replace("'^[a-z0-9-]{1,40}\\Z'", "'.*'"))


async def test_second_identical_call_is_told_the_approval_was_used(guard):
    guard.app.state.guard.settings = guard.settings.model_copy(update={"approval_wait_seconds": 10})
    token = await guard.token()
    calls = [asyncio.create_task(guard.call(token, "transfer_funds", PAY)) for _ in range(2)]
    while guard.app.state.guard.active["operator"] < 2 or not await approvals.pending(guard.pool):
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.2)
    await approve(guard)
    texts = [(await call).text for call in calls]
    assert sorted("already used this approval" in text for text in texts) == [False, True]
    assert guard.calls == [("transfer_funds", PAY)]


async def test_arguments_nobody_could_read_are_refused(guard):
    from conftest import POLICY_TEXT

    rule = 'tool: read_note, scope: "demo:read", action: '
    guard.app.state.guard.policy = Policy(POLICY_TEXT.replace(rule + "allow", rule + "approve"))
    nested = list(range(2000))
    for _ in range(300):
        nested = [nested]
    response = await guard.call(await guard.token(), "read_note", {"name": nested})
    assert "too long for a person" in response.text
    assert await approvals.pending(guard.pool) == [] and guard.calls == []


async def test_restart_cancels_open_approvals(guard):
    token = await guard.token()
    await guard.call(token, "transfer_funds", PAY)
    await approve(guard)
    app = proxy.create_app(guard.settings, guard.app.state.guard.policy)
    async with app.router.lifespan_context(app):
        pass
    assert waiting(await guard.call(token, "transfer_funds", PAY))
    assert guard.calls == []
