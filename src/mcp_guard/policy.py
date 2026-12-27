"""Declarative YAML policy: which agent may call which tool, with which arguments.

Rules for a (server, tool) pair are tried in file order. The first rule whose `when` schema matches the
arguments decides the call. No matching rule means deny.
"""

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from referencing.jsonschema import DRAFT202012

# What `when` may contain. The validator ignores a misspelled keyword, and `format`, which would widen the rule.
_KEYWORDS = Draft202012Validator.VALIDATORS.keys() - {"format", "$ref", "$dynamicRef"}
_KEYWORDS |= {"then", "else", "minContains", "maxContains", "title", "description", "$comment"}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class UpstreamAuth(_Strict):
    env: str
    header: str = "Authorization"
    prefix: str = ""


class Server(_Strict):
    url: str = Field(pattern=r"^https?://")
    auth: UpstreamAuth | None = None


class Agent(_Strict):
    scopes: set[str] = Field(strict=False)
    max_ttl_minutes: int = Field(default=60, ge=1, le=1440)


class Rule(_Strict):
    server: str
    tool: str
    scope: str
    action: Literal["allow", "approve", "deny"]
    when: dict[str, Any] | None = None

    @field_validator("when")
    @classmethod
    def _valid_schema(cls, schema: dict[str, Any] | None) -> dict[str, Any] | None:
        if schema is not None:
            Draft202012Validator.check_schema(schema)
            _check_keywords(schema)
        return schema


def _check_keywords(schema: Any) -> None:
    if isinstance(schema, dict):
        if unknown := schema.keys() - _KEYWORDS:
            raise ValueError(f"unsupported keywords in `when`: {sorted(unknown)}")
        for part in DRAFT202012.subresources_of(schema):
            _check_keywords(part)


class PolicyFile(_Strict):
    version: Literal[1]
    servers: dict[str, Server]
    agents: dict[str, Agent]
    rules: list[Rule]

    @model_validator(mode="after")
    def _known_servers(self) -> "PolicyFile":
        unknown = {rule.server for rule in self.rules} - self.servers.keys()
        if unknown:
            raise ValueError(f"rules refer to unknown servers: {sorted(unknown)}")
        return self


@dataclass(frozen=True)
class Decision:
    action: Literal["allow", "approve", "deny"]
    reason: str


class _NoDuplicateKeys(yaml.SafeLoader):
    """A repeated YAML key silently replaces the first one, which could hide a rule."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        keys = [self.construct_object(key, deep=True) for key, _ in node.value]
        if len(keys) != len(set(keys)):
            raise yaml.YAMLError(f"duplicate key in policy near line {node.start_mark.line + 1}")
        return super().construct_mapping(node, deep)


class Policy:
    def __init__(self, text: str) -> None:
        data = PolicyFile.model_validate(yaml.load(text, Loader=_NoDuplicateKeys))
        self.sha256 = hashlib.sha256(text.encode()).hexdigest()
        self.servers = data.servers
        self.agents = data.agents
        self._rules: dict[tuple[str, str], list[tuple[Rule, Draft202012Validator | None]]] = {}
        for rule in data.rules:
            validator = Draft202012Validator(rule.when) if rule.when is not None else None
            self._rules.setdefault((rule.server, rule.tool), []).append((rule, validator))

    @classmethod
    def load(cls, path: str) -> "Policy":
        return cls(Path(path).read_text(encoding="utf-8"))

    def effective_scopes(self, agent: str, token_scopes: set[str]) -> set[str]:
        """Scopes in the token that the policy still grants, so a policy edit narrows live tokens."""
        known = self.agents.get(agent)
        return token_scopes & known.scopes if known else set()

    def decide(self, server: str, tool: str, arguments: dict[str, Any], scopes: set[str]) -> Decision:
        for rule, validator in self._rules.get((server, tool), []):
            if validator is not None and not validator.is_valid(arguments):
                continue
            if rule.scope not in scopes:
                return Decision("deny", f"missing scope {rule.scope}")
            return Decision(rule.action, f"rule {rule.action} ({rule.scope})")
        return Decision("deny", "no matching rule")

    def visible(self, server: str, tool: str, scopes: set[str]) -> bool:
        """Whether tools/list should show the tool: some non-deny rule is in scope."""
        rules = self._rules.get((server, tool), [])
        return any(rule.action != "deny" and rule.scope in scopes for rule, _ in rules)
