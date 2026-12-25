"""The approver's page. Runs as its own service, on its own port, with its own password."""

import asyncio
import html
import json
import os
import secrets
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from urllib.parse import urlsplit

import asyncpg
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import approvals
from .config import Settings

_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="10">
<title>MCP-Guard approvals</title><style>
body{{font:16px system-ui;max-width:52rem;margin:2rem auto;padding:0 1rem;color:#1b1f24;background:#fff}}
article{{border:1px solid #c4cad1;border-radius:6px;padding:1rem;margin:1rem 0}}
pre{{background:#f3f5f7;padding:.75rem;white-space:pre-wrap;overflow-wrap:anywhere}}
form{{display:inline}}button{{font:inherit;padding:.4rem 1rem;margin-right:.5rem}}
</style></head><body><h1>Calls waiting for approval</h1>{items}</body></html>"""

_ITEM = """<article><h2>{tool}</h2><p>Agent <b>{agent}</b> on server <b>{server}</b>. Expires {expires} UTC.</p>
<pre>{arguments}</pre>
<form method="post" action="/approvals/{id}/approve"><button>Approve once</button></form>
<form method="post" action="/approvals/{id}/deny"><button>Deny</button></form></article>"""


def create_app(settings: Settings | None = None, password: str | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    password = password or os.environ.get("GUARD_ADMIN_PASSWORD", "")
    if len(password) < 16:
        raise ValueError("GUARD_ADMIN_PASSWORD must have at least 16 characters")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with asyncpg.create_pool(settings.database_url, min_size=1, max_size=4, command_timeout=5) as pool:
            app.state.pool = pool
            yield

    app = FastAPI(title="MCP-Guard admin", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    # "admin" is the service name inside Docker Compose.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "admin"])
    basic = HTTPBasic(realm="mcp-guard-admin")

    def approver(request: Request, login: Annotated[HTTPBasicCredentials, Depends(basic)]) -> None:
        user_ok = secrets.compare_digest(login.username.encode(), b"admin")
        if not (secrets.compare_digest(login.password.encode(), password.encode()) and user_ok):
            raise HTTPException(401, "Wrong user or password", {"WWW-Authenticate": 'Basic realm="mcp-guard-admin"'})
        # Browsers resend Basic credentials to any page that posts here, so a foreign Origin is refused.
        origin = request.headers.get("origin")
        if origin is not None and urlsplit(origin).netloc != request.headers.get("host"):
            raise HTTPException(403, "Cross-site request refused")

    @app.get("/healthz")
    async def healthz() -> Response:
        try:
            async with asyncio.timeout(2):
                await app.state.pool.fetchval("SELECT 1")
        except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError):
            return JSONResponse({"status": "unavailable"}, 503)
        return JSONResponse({"status": "ok"})

    @app.get("/", dependencies=[Depends(approver)])
    async def index() -> Response:
        items = [
            _ITEM.format(
                id=row["id"],
                expires=f"{row['expires_at']:%H:%M:%S}",
                # Non-ASCII stays escaped, so look-alike characters are visible to the approver.
                arguments=html.escape(json.dumps(json.loads(row["arguments"]), indent=2)),
                **{key: html.escape(ascii(row[key])[1:-1]) for key in ("agent", "server", "tool")},
            )
            for row in await approvals.pending(app.state.pool)
        ]
        headers = {
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            "Cache-Control": "no-store",
        }
        return HTMLResponse(_PAGE.format(items="".join(items) or "<p>Nothing is waiting.</p>"), headers=headers)

    @app.get("/approvals", dependencies=[Depends(approver)])
    async def list_pending() -> list[dict]:
        return [dict(row) for row in await approvals.pending(app.state.pool)]

    @app.post("/approvals/{approval_id}/{verdict}", dependencies=[Depends(approver)])
    async def decide(approval_id: uuid.UUID, verdict: Literal["approve", "deny"]) -> Response:
        if not await approvals.decide(app.state.pool, settings.audit_key, approval_id, verdict == "approve"):
            raise HTTPException(409, "This request is no longer pending")
        return RedirectResponse("/", 303)

    return app
