import pytest
from conftest import POLICY_TEXT

from mcp_guard.policy import Policy

SCOPES = {"demo:read", "demo:write", "demo:delete", "demo:pay"}


@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        ("read_note", {"name": "a"}, "allow"),
        ("write_note", {"name": "a", "text": "b"}, "allow"),
        ("delete_note", {"name": "a"}, "approve"),
        ("transfer_funds", {"to": "bob", "amount": 1000}, "approve"),
        ("transfer_funds", {"to": "bob", "amount": 1001}, "deny"),
        ("transfer_funds", {"to": "bob", "amount": True}, "deny"),
        ("never_mentioned", {}, "deny"),
    ],
)
def test_first_matching_rule_decides(tool, args, expected):
    assert Policy(POLICY_TEXT).decide("demo", tool, args, SCOPES).action == expected


def test_missing_scope_denies():
    assert Policy(POLICY_TEXT).decide("demo", "write_note", {"name": "a", "text": "b"}, {"demo:read"}).action == "deny"


@pytest.mark.parametrize(
    "change",
    [
        ("action: approve", "action: aprove"),
        ("server: demo, tool: read_note", "server: other, tool: read_note"),
        ("version: 1", "version: 1\nversion: 1"),
        ("type: integer", "type: intger"),
        ("additionalProperties: false", "additionalPropertys: false"),
        ("type: integer, minimum: 1", "type: integer, minimun: 1"),
        ("type: integer", "format: uri"),
        ("type: integer", '$ref: "#/missing"'),
        ("[a-z0-9-]{1,40}", "[a-z0-9-{1,40}"),
        ("max_ttl_minutes", "max_ttl_minute"),
    ],
)
def test_policy_mistakes_stop_startup(change):
    with pytest.raises(Exception):
        Policy(POLICY_TEXT.replace(*change))
