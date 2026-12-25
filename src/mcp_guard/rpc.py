"""Strict parsing of one MCP message.

The proxy decides on the parsed body and forwards that same parsed body, so nothing that two JSON parsers
could read differently (duplicate keys, batches, NaN) is allowed through.
"""

import base64
import binascii
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

MODERN = "2026-07-28"
SUPPORTED = [MODERN, "2025-11-25", "2025-06-18"]
META_VERSION = "io.modelcontextprotocol/protocolVersion"

INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
GUARD_ERROR = -32010
HEADER_MISMATCH = -32020
UNSUPPORTED_VERSION = -32022


class RpcError(Exception):
    def __init__(self, status: int, code: int, message: str, request_id: Any = None, data: Any = None) -> None:
        super().__init__(message)
        self.status, self.request_id = status, request_id
        self.error = {"code": code, "message": message} | ({"data": data} if data is not None else {})

    def body(self) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": self.request_id, "error": self.error}


@dataclass(frozen=True)
class Message:
    method: str
    params: dict[str, Any]
    id: str | int | None  # None for notifications
    version: str | None
    param_headers: dict[str, str]

    @property
    def modern(self) -> bool:
        return self.version == MODERN


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def parse(raw: bytes, headers: Mapping[str, str]) -> Message:
    try:
        body = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_no_constant)
        json.dumps(body, allow_nan=False)  # 1e999 parses to infinity, which cannot be forwarded
    except (ValueError, RecursionError) as exc:
        raise RpcError(400, INVALID_REQUEST, "Body is not a single, unambiguous JSON-RPC message") from exc
    if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
        raise RpcError(400, INVALID_REQUEST, "Body must be one JSON-RPC 2.0 request or notification")

    request_id = body.get("id")
    if "id" in body and (isinstance(request_id, bool) or not isinstance(request_id, str | int)):
        raise RpcError(400, INVALID_REQUEST, "id must be a string or an integer")
    params = body.get("params", {})
    meta = params.get("_meta", {}) if isinstance(params, dict) else None
    if not isinstance(params, dict) or not isinstance(meta, dict):
        raise RpcError(400, INVALID_REQUEST, "params and params._meta must be objects", request_id)

    version = _check_version(headers.get("mcp-protocol-version"), meta.get(META_VERSION), request_id)
    _check_mirror(headers, "mcp-method", body["method"], version, request_id)
    if body["method"] == "tools/call":
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, dict):
            raise RpcError(400, INVALID_REQUEST, "tools/call needs a string name and object arguments", request_id)
        _check_mirror(headers, "mcp-name", name, version, request_id)
    param_headers = _check_param_headers(headers, params.get("arguments"), request_id)
    return Message(body["method"], params, request_id, version, param_headers)


def _check_version(header: str | None, meta: Any, request_id: Any) -> str | None:
    if meta is not None and meta != header:
        raise RpcError(400, HEADER_MISMATCH, "MCP-Protocol-Version does not match the body", request_id)
    if header is not None and header not in SUPPORTED:
        data = {"supported": SUPPORTED, "requested": header}
        raise RpcError(400, UNSUPPORTED_VERSION, "Unsupported protocol version", request_id, data)
    if header == MODERN and meta is None:
        raise RpcError(400, HEADER_MISMATCH, "Body is missing its protocol version", request_id)
    return header


def _check_mirror(headers: Mapping[str, str], name: str, expected: str, version: str | None, request_id: Any) -> None:
    """Mirrored headers are required in the modern protocol and must never contradict the body in any."""
    value = headers.get(name)
    if (value is None and version == MODERN) or (value is not None and _decode(value) != expected):
        raise RpcError(400, HEADER_MISMATCH, f"{name} header is missing or does not match the body", request_id)


def _check_param_headers(headers: Mapping[str, str], arguments: Any, request_id: Any) -> dict[str, str]:
    """Mcp-Param-* headers are forwarded, but only when they repeat a value that is really in the arguments."""
    found = {name: value for name, value in headers.items() if name.startswith("mcp-param-")}
    if found:
        allowed = set(_leaves(arguments))
        for name, value in found.items():
            if _decode(value) not in allowed:
                raise RpcError(400, HEADER_MISMATCH, f"{name} header does not match the arguments", request_id)
    return found


def _leaves(value: Any) -> Iterator[str]:
    waiting = [value]  # not recursive, so deep nesting cannot overflow the stack
    while waiting:
        value = waiting.pop()
        if isinstance(value, dict):
            waiting.extend(value.values())
        elif isinstance(value, bool):
            yield "true" if value else "false"
        elif isinstance(value, str | int):
            yield str(value)


def _decode(value: str) -> str | None:
    if value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    return value


def encode_header(value: str) -> str:
    plain = value.isascii() and value.isprintable() and value == value.strip()
    if plain and not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    return f"=?base64?{base64.b64encode(value.encode('utf-8', 'surrogatepass')).decode()}?="
