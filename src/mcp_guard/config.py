"""Settings read from GUARD_* environment variables."""

import os
from typing import Self

from pydantic import BaseModel, ConfigDict, Field


class Settings(BaseModel):
    # hide_input_in_errors: a too-short secret must not be printed in the startup traceback.
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    database_url: str = Field(repr=False)
    redis_url: str = Field(repr=False)
    jwt_secret: str = Field(min_length=32, repr=False)
    audit_key: str = Field(min_length=32, repr=False)
    policy_file: str = "config/policy.yaml"
    approval_wait_seconds: float = Field(default=20, ge=0, le=60)
    approval_ttl_seconds: int = Field(default=600, ge=1, le=86400)
    approval_max_pending: int = Field(default=20, ge=1)
    agent_max_active: int = Field(default=50, ge=1)
    upstream_timeout_seconds: float = Field(default=60, gt=0)

    @classmethod
    def from_env(cls) -> Self:
        values = {name: os.environ.get(f"GUARD_{name.upper()}") for name in cls.model_fields}
        return cls(**{name: value for name, value in values.items() if value})
