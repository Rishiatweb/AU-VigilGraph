"""Runtime settings, read from environment variables or a .env file (see .env.example)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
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
    twin_dir: Path = Field(default=_REPO_ROOT / "demo_twin", description="Folder holding twin snapshot files.")
    constraints_file: Path = _REPO_ROOT / "infra" / "neo4j" / "constraints.cypher"
    passive_replay_dir: Path | None = Field(
        default=None, description="If set, API passive scans replay this recording instead of using the network."
    )
    openssl_bin: str | None = Field(
        default=None, description="OpenSSL 3.5+ binary for the PQC probe; default: 'openssl' on PATH."
    )
    verify_max_hosts: int = Field(default=100, gt=0, description="Upper bound on hosts contacted per verify scan.")

    @property
    def trusted_keys(self) -> list[str]:
        return [k.strip() for k in self.manifest_trusted_keys.split(",") if k.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
