"""The proxy MCP clients connect to: POST /mcp/{server}."""

import asyncio
import json
import logging
import time
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

import aiohttp
import asyncpg
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace import Span, format_trace_id
from redis.asyncio import Redis
from redis.exceptions import RedisError

from . import approvals, audit, pins
from .config import Settings
from .identity import Identity, InvalidToken, TokenService
from .policy import Policy
from .rpc import GUARD_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, Message, RpcError, parse
from .telemetry import propagator, tracer_provider
from .upstream import OnProgress, Reply, Upstream, UpstreamError

log = logging.getLogger(__name__)
MAX_BODY = 1024 * 1024
POLL_SECONDS = 0.5
HEALTH_SECONDS = 2  # a frozen database can take longer to give up; Docker's 3 s limit covers that
# Everything except these methods and tools/call is refused, so a new protocol feature cannot bypass policy.
PASS_THROUGH = {"initialize", "notifications/initialized", "ping", "server/discover", "tools/list"}


class Guard:
    def __init__(self, settings: Settings, policy: Policy, pool: asyncpg.Pool, redis: Redis, client: aiohttp.ClientSession):
        self.settings, self.policy, self.pool, self.redis = settings, policy, pool, redis
        self.tokens = TokenService(redis, settings.jwt_secret, policy)
        self.audit = audit.AuditWriter(pool, settings.audit_key)
        self.active: Counter[str] = Counter()  # requests in progress for each agent
        self.blocked: set[tuple[str, str]] = set()  # copy of the changed tools: loaded at start, renewed by tools/list
        self.upstreams = {name: Upstream(server, client) for name, server in policy.servers.items()}

    async def handle(self, server: str, request: Request, span: Span) -> Response:
        event = {"event": "decision", "server": server[:200], "trace_id": format_trace_id(span.get_span_context().trace_id)}
        event["policy_sha256"] = self.policy.sha256
        token = _bearer(request)
        try:
            identity = await self.tokens.verify(token)
        except InvalidToken as exc:
            await self._record(span, event | {"decision": "deny", "reason": f"token: {exc}"})
            raise RpcError(401, GUARD_ERROR, "Invalid or expired agent token") from exc
        event |= {"agent": identity.agent, "jti": identity.jti}
        if server not in self.upstreams:
            raise RpcError(404, GUARD_ERROR, "Unknown server")
        if self.active[identity.agent] >= self.settings.agent_max_active:
            await self._record(span, event | {"decision": "deny", "reason": "too many requests at once"})
            raise RpcError(429, GUARD_ERROR, "This agent has too many requests in progress")
        self.active[identity.agent] += 1
        try:
            return await self._handle(server, identity, token, request, span, event)
        finally:
            self.active[identity.agent] -= 1

    async def _handle(
        self, server: str, identity: Identity, token: str, request: Request, span: Span, event: dict[str, Any]
    ) -> Response:
        try:
            message = parse(await _read_body(request), request.headers)
        except RpcError as exc:
            await self._record(span, event | {"decision": "deny", "reason": f"request: {exc}"})
            raise
        event |= {"method": message.method[:200], "protocol": message.version}
        span.set_attribute("mcp_guard.method", event["method"])
        # An older client names its version in the body of initialize, before it can send the header.
        span.set_attribute("mcp_guard.protocol", str(message.version or message.params.get("protocolVersion"))[:40])
        session_id = request.headers.get("mcp-session-id")
        if message.method == "tools/call" and message.id is not None:
            return await self._call(server, identity, token, message, session_id, request, span, event)
        if message.method in PASS_THROUGH:
            reply = await self._forward(server, message, session_id)
            return _respond(message, await self._filter(server, identity, message, reply, event))
        await self._record(span, event | {"decision": "deny", "reason": "method not permitted"})
        raise RpcError(404 if message.modern else 200, METHOD_NOT_FOUND, "Method not permitted by MCP-Guard", message.id)

    async def _call(
        self,
        server: str,
        identity: Identity,
        token: str,
        message: Message,
        session_id: str | None,
        request: Request,
        span: Span,
        event: dict[str, Any],
    ) -> Response:
        tool, arguments = message.params["name"], message.params.get("arguments", {})
        event |= {"tool": tool[:200], "args_sha256": audit.digest(arguments)}
        decision = self.policy.decide(server, tool, arguments, set(identity.scopes))
        action, reason = decision.action, decision.reason
        if action != "deny" and (server, tool) in self.blocked:
            action, reason = "deny", "the server changed this tool's definition"
        if action == "approve" and not approvals.reviewable(arguments):
            action, reason = "deny", "the arguments are too long for a person to review"
        if action == "approve":
            try:
                action, approval_id = await self._await_approval(server, identity, token, tool, arguments, request)
            except InvalidToken:
                await self._record(span, event | {"decision": "deny", "reason": "token ended while waiting for approval"})
                raise
            event["approval_id"] = approval_id
            reason = f"approval {action}"
            if action == "full":
                action, reason = "deny", "too many calls are already waiting for approval"
            if action == "used":
                action, reason = "deny", "an identical call already used this approval"
            if action == "allow" and (server, tool) in self.blocked:
                action, reason = "deny", "the server changed this tool's definition while the call waited"

        # The decision is durable before anything is forwarded. If this write fails, the call is refused.
        decision_hash = await self._record(span, event | {"decision": action, "reason": reason})
        if action == "pending":
            return _respond(message, _pending(message, approval_id))
        if action != "allow":
            return _respond(message, _tool_error(message, f"Blocked by MCP-Guard: {reason}."))

        if isinstance(message.params.get("_meta", {}).get("progressToken"), str | int):
            notes: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
            call = self._run(server, message, session_id, span, event["trace_id"], decision_hash, notes.put_nowait)
            task = asyncio.create_task(call)
            self.active[identity.agent] += 1  # the call goes on after this request handler returns

            def done(_: asyncio.Task[Reply]) -> None:
                self.active[identity.agent] -= 1
                notes.put_nowait(None)

            task.add_done_callback(done)
            return StreamingResponse(
                _stream(message, task, notes),
                media_type="text/event-stream",
                headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
            )
        return _respond(message, await self._run(server, message, session_id, span, event["trace_id"], decision_hash))

    async def _run(
        self,
        server: str,
        message: Message,
        session_id: str | None,
        span: Span,
        trace_id: str,
        decision_hash: str,
        on_progress: OnProgress | None = None,
    ) -> Reply:
        """Forward an allowed call and record how it ended."""
        started, outcome = time.perf_counter(), "unknown"
        try:
            reply = await self._forward(server, message, session_id, on_progress)
            result = (reply.message or {}).get("result", {})
            if result.get("resultType") == "input_required":
                raise RpcError(502, GUARD_ERROR, "The MCP server asked for client input, which MCP-Guard does not relay", message.id)
            if reply.message is not None:
                outcome = "error" if "error" in reply.message or result.get("isError") else "ok"
            return reply
        finally:
            elapsed = round((time.perf_counter() - started) * 1000, 2)
            if span.is_recording():  # a streamed call outlives its span
                span.set_attribute("mcp_guard.outcome", outcome)
            self.audit.submit(
                {"event": "outcome", "outcome": outcome, "for": decision_hash, "trace_id": trace_id, "upstream_ms": elapsed}
            )

    async def _await_approval(
        self, server: str, identity: Identity, token: str, tool: str, arguments: dict[str, Any], request: Request
    ) -> tuple[str, str]:
        """Hold the call briefly while a person decides. Returns (allow | deny | pending | full | used, approval ID)."""
        digest = approvals.call_digest(identity.agent, server, tool, arguments, self.policy.sha256)
        ttl = self.settings.approval_ttl_seconds
        limit = self.settings.approval_max_pending
        if not await approvals.request(self.pool, digest, identity.agent, server, tool, arguments, ttl, limit):
            return "full", ""
        deadline = time.monotonic() + self.settings.approval_wait_seconds
        while True:
            approval_id, status = await approvals.status(self.pool, digest)
            if status == "approved":
                await self.tokens.verify(token)  # it may have expired or been revoked while waiting
                if await request.is_disconnected():
                    return "pending", approval_id
                return "allow" if await approvals.consume(self.pool, digest) else "used", approval_id
            if not approval_id:
                return "used", ""
            if status == "denied":
                return "deny", approval_id
            if status == "expired" or time.monotonic() >= deadline or await request.is_disconnected():
                return "pending", approval_id
            await asyncio.sleep(POLL_SECONDS)

    async def _record(self, span: Span, event: dict[str, Any]) -> str:
        value = await self.audit.submit(event)
        for key, item in event.items():
            if item is not None and key != "trace_id":
                span.set_attribute(f"mcp_guard.{key}", item)
        span.set_attribute("mcp_guard.audit_hash", value)
        return value

    async def _forward(
        self, server: str, message: Message, session_id: str | None, on_progress: OnProgress | None = None
    ) -> Reply:
        try:
            return await self.upstreams[server].send(message, session_id, on_progress)
        except UpstreamError as exc:
            log.warning("upstream %s failed: %s", server, exc)
            raise RpcError(502, GUARD_ERROR, "The MCP server did not give a usable reply; the outcome is unknown", message.id) from exc

    async def _filter(self, server: str, identity: Identity, message: Message, reply: Reply, event: dict[str, Any]) -> Reply:
        """Show only tools this agent may use, and only the features the proxy lets through."""
        result = (reply.message or {}).get("result")
        if result is None:
            return reply
        if message.method == "tools/list":
            tools = result.get("tools") if isinstance(result.get("tools"), list) else []
            scopes = set(identity.scopes)
            tools = [
                tool
                for tool in tools
                if isinstance(tool, dict)
                and isinstance(tool.get("name"), str)
                and self.policy.visible(server, tool["name"], scopes)
            ]
            for name in await pins.see(self.pool, server, tools):
                self.audit.submit(event | {"event": "tool", "decision": "blocked", "tool": name, "reason": "definition changed"})
            self.blocked = await pins.changed(self.pool)
            result["tools"] = [tool for tool in tools if (server, tool["name"]) not in self.blocked]
        if message.method in ("initialize", "server/discover"):
            result["capabilities"] = {"tools": {}}
        if "cacheScope" in result:
            result["cacheScope"] = "private"  # the list now depends on who asked
        return reply


def _bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


async def _read_body(request: Request) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise RpcError(413, INVALID_REQUEST, "Request body is too large")
    return bytes(body)


def _result(message: Message, result: dict[str, Any]) -> Reply:
    return Reply(200, {"jsonrpc": "2.0", "id": message.id, "result": result}, None)


def _tool_error(message: Message, text: str) -> Reply:
    result: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": True}
    return _result(message, result | ({"resultType": "complete"} if message.modern else {}))


def _pending(message: Message, approval_id: str) -> Reply:
    if message.modern:
        # requestState is a label only. The retry is matched by its content, so changing this gains nothing.
        return _result(message, {"resultType": "input_required", "requestState": approval_id})
    return _tool_error(
        message,
        f"MCP-Guard: waiting for a person to approve this call (approval {approval_id}). "
        "It has not run. Repeat the identical call to check again.",
    )


def _respond(message: Message, reply: Reply) -> Response:
    headers = {"Mcp-Session-Id": reply.session_id} if reply.session_id and not message.modern else None
    if message.id is None:
        return Response(status_code=202 if reply.status < 400 else reply.status, headers=headers)
    return JSONResponse(_checked(message, reply), reply.status, headers)


def _checked(message: Message, reply: Reply) -> dict[str, Any]:
    if reply.message is None:
        status = reply.status if reply.status >= 400 else 502
        raise RpcError(status, GUARD_ERROR, "The MCP server returned no reply", message.id)
    return reply.message


async def _stream(
    message: Message, task: asyncio.Task[Reply], notes: asyncio.Queue[dict[str, Any] | None]
) -> AsyncIterator[str]:
    """Send progress as it happens, then the reply. If the client leaves, the call to the server is dropped too."""
    try:
        while (note := await notes.get()) is not None:
            yield _event(note)
        try:
            final = _checked(message, task.result())
        except RpcError as exc:
            final = exc.body()
        yield _event(final)
    finally:
        task.cancel()


def _event(message: dict[str, Any]) -> str:
    return f"data: {json.dumps(message)}\n\n"


def _foreign_origin(request: Request) -> bool:
    """A web page must not reach the proxy through a victim's browser (DNS rebinding)."""
    origin = urlsplit(request.headers.get("origin", ""))
    return origin.scheme in ("http", "https") and origin.hostname not in ("localhost", "127.0.0.1", "::1")


async def _keep(conn: asyncpg.Connection) -> None:
    """Skip the reset query asyncpg sends after every use. The proxy never changes session state."""


def create_app(
    settings: Settings | None = None,
    policy: Policy | None = None,
    provider: TracerProvider | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    policy = policy or Policy.load(settings.policy_file)
    provider = provider or tracer_provider()
    tracer = provider.get_tracer("mcp_guard")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        timeout = aiohttp.ClientTimeout(total=settings.upstream_timeout_seconds, sock_connect=5)
        async with (
            asyncpg.create_pool(settings.database_url, min_size=2, max_size=10, command_timeout=5, reset=_keep) as pool,
            Redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=5) as redis,
            # No shared connection limit: one agent could use it up. agent_max_active limits each agent instead.
            aiohttp.ClientSession(
                timeout=timeout, cookie_jar=aiohttp.DummyCookieJar(), connector=aiohttp.TCPConnector(limit=0)
            ) as client,
        ):
            app.state.guard = Guard(settings, policy, pool, redis, client)
            app.state.guard.blocked = await pins.changed(pool)
            await approvals.cancel_open(pool)  # the policy may have changed
            yield
            await app.state.guard.audit.close()
        provider.force_flush()

    app = FastAPI(title="MCP-Guard", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    async def healthz() -> Response:
        guard = app.state.guard
        try:
            async with asyncio.timeout(HEALTH_SECONDS):
                await guard.pool.fetchval("SELECT 1")
                await guard.redis.ping()
        except (asyncpg.PostgresError, asyncpg.InterfaceError, RedisError, OSError) as exc:
            log.error("health check failed: %s", type(exc).__name__)
            return JSONResponse({"status": "unavailable"}, 503)
        return JSONResponse({"status": "ok"})

    @app.post("/mcp/{server}")
    async def mcp(server: str, request: Request) -> Response:
        parent = propagator.extract(dict(request.headers))
        with tracer.start_as_current_span("mcp_guard.request", context=parent) as span:
            try:
                if _foreign_origin(request):
                    raise RpcError(403, INVALID_REQUEST, "Origin not allowed")
                return await app.state.guard.handle(server, request, span)
            except RpcError as exc:
                error = exc
            except InvalidToken:
                error = RpcError(401, GUARD_ERROR, "Invalid or expired agent token")
            except (asyncpg.PostgresError, asyncpg.InterfaceError, RedisError, OSError, TimeoutError) as exc:
                log.error("refused a request because a dependency failed: %s", type(exc).__name__)
                error = RpcError(503, GUARD_ERROR, "MCP-Guard cannot authorize or audit right now; nothing was forwarded")
            span.set_attribute("mcp_guard.error", str(error))
            headers = {"WWW-Authenticate": 'Bearer realm="mcp-guard"'} if error.status == 401 else None
            return JSONResponse(error.body(), error.status, headers)

    return app
