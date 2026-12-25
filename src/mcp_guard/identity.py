"""Short-lived agent tokens: signed JWTs that must also be registered in Redis.

Redis is an allow-list, not a deny-list. Losing it invalidates every token instead of un-revoking some.
"""

import time
import uuid
from dataclasses import dataclass

import jwt
from redis.asyncio import Redis

from .policy import Policy

ISSUER = "mcp-guard"
AUDIENCE = "mcp-guard-proxy"


class InvalidToken(Exception):
    """The token is missing, malformed, expired, revoked or not ours."""


@dataclass(frozen=True)
class Identity:
    agent: str
    jti: str
    scopes: frozenset[str]


def _key(jti: str) -> str:
    return f"guard:token:{jti}"


class TokenService:
    def __init__(self, redis: Redis, secret: str, policy: Policy) -> None:
        self._redis, self._secret, self._policy = redis, secret, policy

    async def issue(self, agent: str, scopes: set[str] | None = None, ttl_seconds: int | None = None) -> tuple[str, str]:
        """Return (token, jti). Scopes default to everything the policy grants the agent."""
        grant = self._policy.agents.get(agent)
        if grant is None:
            raise ValueError(f"agent {agent!r} is not in the policy")
        scopes = grant.scopes if scopes is None else scopes
        if not scopes <= grant.scopes:
            raise ValueError(f"policy does not grant {sorted(scopes - grant.scopes)} to {agent!r}")
        limit = grant.max_ttl_minutes * 60
        ttl = limit if ttl_seconds is None else ttl_seconds
        if not 0 < ttl <= limit:
            raise ValueError(f"token lifetime must be between 1 and {limit} seconds")
        now, jti = int(time.time()), str(uuid.uuid4())
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": agent, "jti": jti, "iat": now, "exp": now + ttl}
        token = jwt.encode({**claims, "scopes": sorted(scopes)}, self._secret, algorithm="HS256")
        await self._redis.set(_key(jti), agent, ex=ttl)
        return token, jti

    async def revoke(self, jti: str) -> bool:
        return bool(await self._redis.delete(_key(jti)))

    async def verify(self, token: str) -> Identity:
        try:
            claims = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
            )
        except jwt.PyJWTError as exc:
            raise InvalidToken(type(exc).__name__) from exc
        agent, scopes = claims["sub"], claims.get("scopes")
        if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
            raise InvalidToken("malformed scopes")
        if await self._redis.get(_key(claims["jti"])) != agent:
            raise InvalidToken("revoked or unknown token")
        return Identity(agent, claims["jti"], frozenset(self._policy.effective_scopes(agent, set(scopes))))
