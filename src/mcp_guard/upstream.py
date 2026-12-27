"""Forward a checked message to an MCP server with the real credential, and clean what comes back."""

import json
import os
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any

import aiohttp

from .policy import Server
from .rpc import Message, encode_header

OnProgress = Callable[[dict[str, Any]], None]
MAX_RESPONSE = 10 * 1024 * 1024
META_PREFIX = "io.modelcontextprotocol/"
META_PLAIN = {"progressToken", "traceparent", "tracestate", "baggage"}
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"


class UpstreamError(Exception):
    """The server was unreachable or answered with something that is not a usable MCP reply."""


@dataclass(frozen=True)
class Reply:
    status: int
    message: dict[str, Any] | None
    session_id: str | None


class Upstream:
    def __init__(self, server: Server, client: aiohttp.ClientSession) -> None:
        self._url, self._client = server.url, client
        self._auth: dict[str, str] = {}
        self._secret = ""
        if server.auth:
            self._secret = os.environ.get(server.auth.env, "")
            if len(self._secret) < 8:
                raise ValueError(f"{server.auth.env} must hold the upstream key (at least 8 characters)")
            self._auth = {server.auth.header: server.auth.prefix + self._secret}

    async def send(self, message: Message, session_id: str | None, on_progress: OnProgress | None = None) -> Reply:
        # Headers are built from scratch: nothing the client sent, such as its own token, is passed along.
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        headers |= message.param_headers
        if message.version:
            headers["MCP-Protocol-Version"] = message.version
        if message.modern:
            headers["Mcp-Method"] = encode_header(message.method)
            if message.method == "tools/call":
                headers["Mcp-Name"] = encode_header(message.params["name"])
        elif session_id:
            headers["Mcp-Session-Id"] = session_id
        headers |= self._auth
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": message.method, "params": _outgoing(message)}
        if message.id is not None:
            body["id"] = message.id
        timeout = self._client.timeout
        if on_progress:  # a tool that keeps reporting may run on; only silence ends it
            timeout = aiohttp.ClientTimeout(total=None, sock_connect=timeout.sock_connect, sock_read=timeout.total)
        try:
            async with self._client.post(
                self._url, headers=headers, data=json.dumps(body).encode(), allow_redirects=False, timeout=timeout
            ) as response:
                if 300 <= response.status < 400:
                    raise UpstreamError("unexpected redirect")
                if response.status in (401, 403):  # passed on, it would look like a problem with the agent's token
                    raise UpstreamError(f"the server refused the upstream key ({response.status})")
                reply = None if message.id is None else await self._read(response, message, on_progress)
                session_id = response.headers.get("mcp-session-id")
                if session_id and self._secret and self._secret in session_id:
                    raise UpstreamError("credential in session ID")
                return Reply(response.status, self._redact(reply), session_id)
        except (aiohttp.ClientError, TimeoutError, ValueError, RecursionError) as exc:
            raise UpstreamError(type(exc).__name__) from exc

    def _redact(self, reply: dict[str, Any] | None) -> dict[str, Any] | None:
        """Remove the upstream key if the server echoes it, however the JSON escaped it."""
        if reply is None or not self._secret:
            return reply
        return json.loads(json.dumps(reply, allow_nan=False).replace(json.dumps(self._secret)[1:-1], "[REDACTED]"))

    async def _read(
        self, response: aiohttp.ClientResponse, message: Message, on_progress: OnProgress | None
    ) -> dict[str, Any] | None:
        """Return the reply to our request, from plain JSON or from an event stream. None if there is none."""
        if response.headers.get("content-type", "").startswith("text/event-stream"):
            async for data in _events(response):
                if on_progress and (note := _progress(data, message)):
                    on_progress(self._redact(note))
                elif found := _reply(data, message.id):
                    return found
            return None
        raw = bytearray()
        async for chunk in response.content.iter_any():
            raw += chunk
            if len(raw) > MAX_RESPONSE:
                raise ValueError("response too large")
        try:
            return _reply(bytes(raw), message.id)
        except ValueError:
            if response.ok:
                raise
            return None  # an error page: its status is enough


def _outgoing(message: Message) -> dict[str, Any]:
    """Keep only what was checked, and advertise no client features: the proxy does not relay prompts to users."""
    params = dict(message.params)
    if message.method == "tools/call":
        params = {key: params[key] for key in ("name", "arguments", "_meta") if key in params}
        if "_meta" in params:  # other metadata was seen by neither the policy nor the approver
            meta = params["_meta"].items()
            params["_meta"] = {key: value for key, value in meta if key.startswith(META_PREFIX) or key in META_PLAIN}
    if message.method == "initialize":
        params["capabilities"] = {}
    if META_CAPABILITIES in params.get("_meta", {}):
        params["_meta"] = params["_meta"] | {META_CAPABILITIES: {}}
    return params


def _reply(raw: bytes, request_id: str | int) -> dict[str, Any] | None:
    message = json.loads(raw)
    if not isinstance(message, dict) or "method" in message or message.get("id") not in (request_id, None):
        return None
    if isinstance(message.get("result"), dict):
        return {"jsonrpc": "2.0", "id": request_id, "result": message["result"]} if "id" in message else None
    if isinstance(message.get("error"), dict):
        return {"jsonrpc": "2.0", "id": request_id, "error": message["error"]}
    return None


def _progress(raw: bytes, message: Message) -> dict[str, Any] | None:
    """A progress note about this very call. Every other server-sent notification or request is dropped."""
    note = json.loads(raw)
    if not isinstance(note, dict) or note.get("method") != "notifications/progress" or "id" in note:
        return None
    params = note.get("params")
    if not isinstance(params, dict) or params.get("progressToken") != message.params["_meta"]["progressToken"]:
        return None
    return {"jsonrpc": "2.0", "method": "notifications/progress", "params": params}


async def _events(response: aiohttp.ClientResponse) -> AsyncIterator[bytes]:
    """Yield the data of each server-sent event. Splits on newlines only, as U+2028 is legal inside JSON."""
    buffer, data, total = bytearray(), [], 0
    async for chunk in response.content.iter_any():
        total += len(chunk)
        if total > MAX_RESPONSE:
            raise ValueError("response too large")
        buffer += chunk
        if b"\n" not in chunk:  # do not rescan a long line for every chunk of it
            continue
        *lines, buffer = buffer.split(b"\n")
        for line in lines:
            line = bytes(line).rstrip(b"\r")
            if line.startswith(b"data:"):
                data.append(line[5:].removeprefix(b" "))
            elif not line and data:
                payload, data = b"\n".join(data), []
                if payload.strip():
                    yield payload
