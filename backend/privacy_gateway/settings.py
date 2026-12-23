"""Environment-driven settings. Secrets are never hardcoded."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gateway_env: str = "local"
    gateway_host: str = "0.0.0.0"
    gateway_port: int = 8000
    gateway_public_url: str = "http://localhost:8000"
    cors_origins: str = "http://localhost:5173,http://localhost:4173,http://localhost:8080"

    gateway_api_token: str = "local-dev-agent-token"
    decode_ui_username: str = "privacy.officer"
    decode_ui_password: str = "local-dev-decode-password"
    decode_ui_jwt_secret: str = "local-dev-jwt-secret-change-me"

    vault_master_key: str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    vault_backend: str = "sqlite"
    vault_sqlite_path: str = "./data/vault.sqlite"
    vault_postgres_dsn: str = ""
    vault_redis_url: str = ""
    vault_ttl_hours: int = 24

    audit_sqlite_path: str = "./data/audit.sqlite"

    policy_path: str = str(_repo_root() / "config" / "schema_policy.yaml")
    default_k: int = 5
    mode2_max_rows: int = 200

    database_adapter: str = "duckdb"
    duckdb_path: str = "./data/synthetic_clinic.duckdb"

    postgres_dsn: str = ""
    postgres_statement_timeout_ms: int = 15000

    snowflake_account: str = "<SNOWFLAKE_ACCOUNT>"
    snowflake_user: str = "GATEWAY_READONLY_SVC"
    snowflake_password: str = ""
    snowflake_private_key_path: str = ""
    snowflake_role: str = "GATEWAY_READONLY_SVC"
    snowflake_warehouse: str = "GATEWAY_READONLY_WH"
    snowflake_database: str = "CLINIC_DW"
    snowflake_schema: str = "PREP"
    snowflake_region: str = ""

    mcp_allowed_hosts: str = "localhost:*,127.0.0.1:*"
    mcp_allowed_origins: str = "http://localhost:*,http://127.0.0.1:*"

    data_dir: str = "./data"

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def mcp_host_list(self) -> list[str]:
        return [item.strip() for item in self.mcp_allowed_hosts.split(",") if item.strip()]

    @property
    def mcp_origin_list(self) -> list[str]:
        return [item.strip() for item in self.mcp_allowed_origins.split(",") if item.strip()]

    def resolve_path(self, value: str) -> Path:
        path = Path(value)
        if not path.is_absolute():
            path = Path.cwd() / path
        return path


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
    return settings
