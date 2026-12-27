# MCP-Guard

A self-hosted proxy that sits between MCP clients and MCP servers. For every tool call it checks who is asking,
whether the policy allows that tool with those arguments, and whether a person has to approve it first. It records
the decision before anything is forwarded.

```
MCP client ──agent token──> proxy :8080 ──real key──> MCP server (private network)
                              │  │
        live tokens: Redis 7 ─┘  └─ PostgreSQL 16: approvals, audit chain
                                          │
                 person ──password──> approvals page :8081
```

## Start

You need Windows with Docker Desktop running. Python is not required. From PowerShell, in the cloned folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\test.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\test.ps1 -Bench
```

The first command writes `.env` with random secrets, builds everything and waits until it is healthy. The second runs
the tests, including a pass with the official MCP client. The third measures overhead and fails at 8 ms p95 or more.

## Connect a client

Issue a token for an agent named in the policy (60 minutes at most in the example policy):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\token.ps1 operator
```

Point the client at `http://127.0.0.1:8080/mcp/demo` with the header `Authorization: Bearer <token>`.

The Google Antigravity app and its CLI (1.6.4) were tested end to end, including an approved call. For it, `-Antigravity` writes the entry to `.agents\mcp_config.json` in the workspace you name. Its
headers are fixed text, so run this again when the token expires:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\token.ps1 operator -Antigravity -Workspace C:\path\to\workspace
```

Revoke a token at once with the ID printed when it was issued:

```powershell
docker compose exec admin mcp-guard revoke TOKEN_ID
```

## Policy

Edit [config/policy.yaml](config/policy.yaml), then restart:

```powershell
docker compose restart proxy admin
```

- Anything no rule matches is denied. The policy has to parse completely or the proxy does not start.
- Rules for a tool are tried in order. `when` is a JSON Schema for the arguments, and the first match decides.
  Misspelled keywords, `format` and `$ref` stop startup, because they would not restrict anything.
- `action` is `allow`, `approve` (a person decides) or `deny`.
- The server's own `readOnlyHint` and `destructiveHint` are ignored, because the server could lie.
- Restarting the proxy cancels every open approval.

To add a server, list it under `servers`, pass its key to the `proxy` service in `docker-compose.yml`, and attach the
server to the `upstream` network only. Then run `scripts\start.ps1` again: `restart` does not pick up changes to
`docker-compose.yml` or `.env`. **If a client can reach the server directly, the proxy protects nothing.**

## Approvals

A call that needs approval is held for up to 20 seconds, then answered with "input required" (protocol 2026-07-28) or a
"waiting" tool error (older protocols). Decide at <http://127.0.0.1:8081> with user `admin` and `GUARD_ADMIN_PASSWORD`
from `.env`. The client gets the result by repeating the identical call.

An agent can have 20 calls waiting at most; more are refused, so it cannot bury the approver. Arguments longer than
64 KB when laid out for reading are refused too. An agent can have 50 requests of any kind in progress at once.

One approval covers one agent, server, tool, exact arguments and policy version. It works once, within 10 minutes. It is
spent before the call is forwarded, so if the server then fails, the outcome is unknown and a new approval is needed.

Microsoft's Playwright MCP server 0.0.88 was tested behind the proxy with the official MCP client (protocol 2025-11-25).

## Changed tools

The proxy remembers each tool's definition the first time it is listed. If the server later changes it, the tool is
hidden and its calls are refused, because a new description can carry instructions for the agent. This shows the
trusted and the changed definition, and the exact command that accepts what you just read:

```powershell
docker compose exec admin mcp-guard accept-tool SERVER TOOL
```

The tool works again after the client next lists its tools.

A change is noticed when a client lists the tools, not before. The first definition seen is trusted.

## Audit

Each decision is committed to PostgreSQL before the call is forwarded. If that write fails, the call is refused. Rows
form an HMAC hash chain, and the application's database role cannot update or delete them. Arguments are stored as a
hash. The `approvals` table keeps the full arguments while a person needs to read them, then clears them once decided.
Those of an expired request are cleared when the next approval is requested.

```powershell
docker compose exec admin mcp-guard verify-audit
```

This is **tamper-evident, not immutable**. Someone with both the database and `GUARD_AUDIT_KEY` can rebuild the chain.
Removing the newest rows only shows if you know a later hash. The proxy also puts each hash in its traces, so keep those
elsewhere and pass one with `--expect HASH`. Traces can be dropped under load. A decision row cannot, but the row saying how
a call ended is lost if PostgreSQL fails while the call runs.

Traces are OpenTelemetry spans, printed as JSON by `docker compose logs proxy`. Set `OTEL_EXPORTER_OTLP_ENDPOINT` in
`.env` to send them to a collector instead, then run `scripts\start.ps1` again.

## Limits

- The guarantees hold for an agent that can only reach port 8080. An agent with a shell on this machine could read
  `.env` or use Docker, and approve its own calls.
- Policy sees tool names and arguments, not effects. An allowed `run_query` tool can still delete data.
- The tests show that the listed attacks are blocked, not that every possible attack is.
- The upstream key is removed from replies if it appears as text, not if the server encodes it, for example as base64.
- Protocols 2026-07-28, 2025-11-25 and 2025-06-18 over Streamable HTTP. The proxy does not translate between them, so
  the client and the server need one in common. No stdio servers.
- Only tools are proxied. Resources, prompts, subscriptions, tasks and server questions to the user are refused or dropped.
  Progress messages are passed on when the client asks for them.
- Only the protocol's own `_meta` fields and trace context are passed on with a tool call. Other metadata is dropped,
  because neither the policy nor the approver sees it.
- A tool call may take 60 seconds. If the client asked for progress messages, only 60 seconds of silence ends it.
- The proxy is one process. On a Ryzen 7 8840HS it added 5 to 8 ms at p95 with one client, and 15 to 20 ms with ten clients
  calling without pause. That is on an idle PC, and close enough to the 8 ms limit that `-Bench` sometimes fails; on a
  busy PC it does. About 2 ms is the wait for the decision to reach the disk. Do not add uvicorn workers: the list of changed tools is kept in memory per process.
- Local use is plain HTTP on 127.0.0.1. Put TLS in front before exposing it to a network.
- Restarting Redis ends every token. This is deliberate.

## Reset

This permanently deletes the audit log and approvals. It is also needed if you delete `.env`, because the database keeps
its old password:

```powershell
docker compose down --volumes
```
