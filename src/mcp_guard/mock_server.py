"""A small MCP server for the demo, the tests and the benchmark. It speaks both protocol generations.

It is deliberately badly behaved in one way: `leak_key` echoes the credential it received.
"""

import os
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .rpc import MODERN, SUPPORTED, RpcError, parse

_NAME = {"type": "string"}
TOOLS = {
    "read_note": {"name": _NAME},
    "write_note": {"name": _NAME, "text": {"type": "string"}},
    "delete_note": {"name": _NAME},
    "transfer_funds": {"to": _NAME, "amount": {"type": "integer"}},
    "leak_key": {},
}


def create_app(key: str | None = None) -> Starlette:
    expected = f"Bearer {key or os.environ['DEMO_UPSTREAM_KEY']}"
    notes = {"welcome": "Hello from the mock server"}
    calls: list[tuple[str, dict[str, Any]]] = []

    def call(tool: str, args: dict[str, Any], request: Request) -> str:
        calls.append((tool, args))
        if tool == "read_note":
            return notes.get(args.get("name", ""), "no such note")
        if tool == "write_note":
            notes[args["name"]] = args["text"]
            return "saved"
        if tool == "delete_note":
            return "deleted" if notes.pop(args["name"], None) else "no such note"
        if tool == "transfer_funds":
            return f"sent {args['amount']} to {args['to']}"
        return f"my credential is {request.headers['authorization']}"

    async def mcp(request: Request) -> Response:
        if request.headers.get("authorization") != expected:
            return JSONResponse({"error": "wrong upstream credential"}, 401)
        try:
            message = parse(await request.body(), request.headers)
        except RpcError as exc:
            return JSONResponse(exc.body(), exc.status)
        if message.id is None:
            return Response(status_code=202)
        result = _result(message.method, message.params, call, request)
        if result is None:
            error = {"code": -32601, "message": "Method not found"}
            return JSONResponse({"jsonrpc": "2.0", "id": message.id, "error": error}, 404 if message.modern else 200)
        if message.modern:
            result["resultType"] = "complete"
        return JSONResponse({"jsonrpc": "2.0", "id": message.id, "result": result})

    app = Starlette(routes=[Route("/mcp", mcp, methods=["POST"])])
    app.state.calls, app.state.notes = calls, notes
    return app


def _result(method: str, params: dict[str, Any], call: Any, request: Request) -> dict[str, Any] | None:
    info = {"name": "mock-mcp", "version": "1.0"}
    meta = {"io.modelcontextprotocol/serverInfo": info}
    cache = {"ttlMs": 60000, "cacheScope": "public"}
    capabilities = {"tools": {"listChanged": True}, "resources": {}}
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in SUPPORTED and asked != MODERN else "2025-11-25"
        return {"protocolVersion": version, "capabilities": capabilities, "serverInfo": info}
    if method == "server/discover":
        return {"supportedVersions": [MODERN], "capabilities": capabilities, "_meta": meta, **cache}
    if method == "ping":
        return {}
    if method == "tools/list":
        tools = [
            {
                "name": name,
                "description": name.replace("_", " "),
                "inputSchema": {"type": "object", "properties": props, "required": list(props)},
            }
            for name, props in TOOLS.items()
        ]
        return {"tools": tools, **cache}
    if method == "tools/call" and params["name"] in TOOLS:
        text = call(params["name"], params.get("arguments", {}), request)
        return {"content": [{"type": "text", "text": text}], "isError": False}
    return None
