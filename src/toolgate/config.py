"""Gateway configuration loaded from environment variables."""

from __future__ import annotations

from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    """Runtime settings for the ToolGate HTTP reverse proxy."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    toolgate_env: Literal["development", "test", "production"] = Field(
        default="development",
        validation_alias="TOOLGATE_ENV",
    )
    toolgate_host: str = Field(default="0.0.0.0", validation_alias="TOOLGATE_HOST")  # noqa: S104
    toolgate_port: int = Field(default=8080, ge=1, le=65535, validation_alias="TOOLGATE_PORT")
    policy_version: str = Field(default="v0.1.0", min_length=1, validation_alias="POLICY_VERSION")
    opa_url: str = Field(default="http://localhost:8181", min_length=1, validation_alias="OPA_URL")
    opa_timeout_ms: int = Field(default=50, ge=5, le=10000, validation_alias="OPA_TIMEOUT_MS")

    database_url: str = Field(
        default="postgresql+asyncpg://toolgate_writer:change-me-writer@localhost:5432/toolgate",
        min_length=1,
        validation_alias="DATABASE_URL",
    )
    audit_database_url: str = Field(
        default="postgresql+asyncpg://toolgate_auditor:change-me-auditor@localhost:5432/toolgate",
        min_length=1,
        validation_alias="AUDIT_DATABASE_URL",
    )
    toolgate_audit_key: str = Field(
        default="dev-audit-key-replace-me",
        min_length=1,
        validation_alias="TOOLGATE_AUDIT_KEY",
    )
    db_pool_size: int = Field(default=5, ge=1, le=100, validation_alias="DB_POOL_SIZE")
    db_max_overflow: int = Field(default=10, ge=0, le=100, validation_alias="DB_MAX_OVERFLOW")

    downstream_gateway_credential: str = Field(
        default="dev-gateway-to-tool-secret",
        min_length=1,
        validation_alias="DOWNSTREAM_GATEWAY_CREDENTIAL",
    )
    args_hmac_secret: str = Field(
        default="dev-only-hmac-secret-replace-me",
        min_length=1,
        validation_alias="ARGS_HMAC_SECRET",
    )
    max_calls_per_minute: int = Field(
        default=60,
        ge=1,
        le=10000,
        validation_alias="MAX_CALLS_PER_MINUTE",
    )
    max_high_risk_calls_per_session: int = Field(
        default=5,
        ge=1,
        le=1000,
        validation_alias="MAX_HIGH_RISK_CALLS_PER_SESSION",
    )
    downstream_default_timeout_ms: int = Field(
        default=5000,
        ge=50,
        le=60000,
        validation_alias="DOWNSTREAM_DEFAULT_TIMEOUT_MS",
    )
