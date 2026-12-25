"""Operator commands: issue and revoke agent tokens, check the audit chain."""

import argparse
import asyncio
import sys

import asyncpg
from redis.asyncio import Redis

from . import audit, pins
from .config import Settings
from .identity import TokenService
from .policy import Policy


async def _run(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    conn = await asyncpg.connect(settings.database_url)
    try:
        if args.command == "verify-audit":
            try:
                rows, head = await audit.verify(conn, settings.audit_key, args.expect)
            except ValueError as exc:
                print(f"FAILED: {exc}", file=sys.stderr)
                return 1
            print(f"OK: {rows} rows, head {head}")
            return 0
        if args.command == "accept-tool":
            if args.sha256 is None:
                found = await pins.compare(conn, args.server, args.tool)
                if found is None:
                    print("FAILED: that tool is not blocked", file=sys.stderr)
                    return 1
                # Printed as stored: escaped ASCII, so look-alike or control characters stay visible.
                print(f"trusted: {found['definition']}\n\nchanged: {found['changed_definition']}\n")
                print(f"To trust the changed one, run this again with: --sha256 {found['changed']}")
                return 0
            async with conn.transaction():
                if not await pins.accept(conn, args.server, args.tool, args.sha256):
                    print("FAILED: that is not the tool's newest changed definition; look at it again", file=sys.stderr)
                    return 1
                event = {"event": "tool", "decision": "accepted", "server": args.server, "tool": args.tool, "sha256": args.sha256}
                await audit.append(conn, settings.audit_key, [event])
            print("accepted")
            return 0
        async with Redis.from_url(settings.redis_url, decode_responses=True) as redis:
            tokens = TokenService(redis, settings.jwt_secret, Policy.load(settings.policy_file))
            if args.command == "revoke":
                found = await tokens.revoke(args.jti)
                event = {"event": "token", "decision": "revoked", "jti": args.jti, "found": found}
                output = "revoked" if found else "no live token has that ID"
            else:
                try:
                    ttl = args.minutes * 60 if args.minutes is not None else None
                    token, jti = await tokens.issue(args.agent, set(args.scope) or None, ttl)
                except ValueError as exc:
                    print(f"FAILED: {exc}", file=sys.stderr)
                    return 1
                event = {"event": "token", "decision": "issued", "agent": args.agent, "jti": jti}
                print(f"token ID (for revoking): {jti}", file=sys.stderr)
                output = token
        async with conn.transaction():
            await audit.append(conn, settings.audit_key, [event])
        print(output)
        return 0
    finally:
        await conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="mcp-guard")
    commands = parser.add_subparsers(dest="command", required=True)
    token = commands.add_parser("token", help="issue a short-lived agent token")
    token.add_argument("agent")
    token.add_argument("--scope", action="append", default=[], help="narrow the token; repeatable")
    token.add_argument("--minutes", type=int, help="lifetime; defaults to the agent's maximum")
    commands.add_parser("revoke", help="revoke a token now").add_argument("jti")
    accept = commands.add_parser("accept-tool", help="show, then trust, the new definition of a blocked tool")
    accept.add_argument("server")
    accept.add_argument("tool")
    accept.add_argument("--sha256", help="accept the definition with this hash, as shown without this option")
    check = commands.add_parser("verify-audit", help="check the audit hash chain")
    check.add_argument("--expect", help="a hash seen earlier that must still be in the chain")
    sys.exit(asyncio.run(_run(parser.parse_args())))


if __name__ == "__main__":
    main()
