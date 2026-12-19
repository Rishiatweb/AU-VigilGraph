"""Runtime settings, read from environment variables or a .env file (see .env.example)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", _REPO_ROOT / ".env"), extra="ignore")

    app_env: str = Field(default="dev", description="dev | demo | prod")

    neo4j_uri: str = "bolt://127.0.0.1:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "vigilgraph-dev"

    database_url: str = "postgresql://vigil:vigil-dev@127.0.0.1:5433/vigilgraph"

    manifest_trusted_keys: str = Field(
        default="", description="Comma-separated base64 Ed25519 public keys allowed to sign scope manifests."
    )
    api_tokens: SecretStr = Field(
        default=SecretStr(""),
        description="Comma-separated 'name:role:token' triples; role is analyst or operator. "
                    "Empty disables API access control outside prod, and refuses to start in prod.",
    )
    twin_dir: Path = Field(default=_REPO_ROOT / "demo_twin", description="Folder holding twin snapshot files.")
    constraints_file: Path = _REPO_ROOT / "infra" / "neo4j" / "constraints.cypher"
    passive_replay_dir: Path | None = Field(
        default=None, description="If set, API passive scans replay this recording instead of using the network."
    )
    openssl_bin: str | None = Field(
        default=None, description="OpenSSL 3.5+ binary for the PQC probe; default: 'openssl' on PATH."
    )
    verify_max_hosts: int = Field(default=100, gt=0, description="Upper bound on hosts contacted per verify scan.")
    operator_signing_key_file: Path | None = Field(
        default=None, description="Ed25519 private key the API uses to sign seed-domain scopes (POST /scope/seed). "
                                  "Its public key must be in MANIFEST_TRUSTED_KEYS. Unset: seed scans are disabled.")

    # Scheduled scans (#18). 0 turns the schedule off. The job scans under the manifest given here, or
    # the twin's signed manifest when blank; mode 'twin' reloads scan_schedule_snapshot.
    scan_schedule_minutes: float = Field(default=0, ge=0, description="Minutes between scheduled scans; 0 = off.")
    scan_schedule_mode: Literal["twin", "passive", "passive_and_verify"] = "passive"
    scan_schedule_manifest_id: str = ""
    scan_schedule_snapshot: str = "snapshot_t1_baseline.json"

    llm_enabled: bool = False
    llm_provider: Literal["openrouter", "groq"] = "openrouter"
    llm_allow_failover: bool = False
    llm_canaries: SecretStr = SecretStr("VIGIL-DEMO-CANARY")
    llm_timeout_seconds: float = Field(default=25, gt=0, le=120)
    llm_max_tokens: int = Field(default=1500, ge=128, le=4096)
    openrouter_api_key: SecretStr = SecretStr("")
    groq_api_key: SecretStr = SecretStr("")
    openrouter_model: str = "openai/gpt-5.4-mini"
    openrouter_reasoning_model: str = "openai/gpt-5.4"
    groq_model: str = "openai/gpt-oss-20b"
    groq_reasoning_model: str = "openai/gpt-oss-120b"

    @field_validator("passive_replay_dir", "openssl_bin", "operator_signing_key_file", mode="before")
    @classmethod
    def _blank_is_unset(cls, value: object) -> object:
        # `PASSIVE_REPLAY_DIR=` in .env would otherwise become Path("."), which reads as "set".
        return None if isinstance(value, str) and not value.strip() else value

    @property
    def trusted_keys(self) -> list[str]:
        return [k.strip() for k in self.manifest_trusted_keys.split(",") if k.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
