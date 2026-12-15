"""Offline scoring examples and the independent FinBank T1 scenario."""

from datetime import date
from hashlib import sha256
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.config import get_settings

PUBLIC_DIGEST = "502c253b3e99a0d75bdd212bd8896ec065dc3c30564de2f86b01506dc5fa5a33"


class DemoAdvisory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    advisory_id: Literal["DEMO-UI-001"]
    synthetic: Literal[True]
    as_of: date
    technology_key: Literal["cpe:2.3:a:finbank_demo:ui_components:1.0:*:*:*:*:*:*:*"]
    cvss_score: float = Field(ge=0, le=10)
    epss_percentile: float = Field(ge=0, le=1)
    kev_listed: bool = Field(strict=True)


def _reference_dir(directory: Path | None) -> Path:
    return directory if directory is not None else get_settings().twin_dir / "reference"


def load_scenario(directory: Path | None = None) -> DemoAdvisory:
    return DemoAdvisory.model_validate_json((_reference_dir(directory) / "t1_scenario.json").read_bytes())


def public_example_bytes(directory: Path | None = None) -> bytes:
    """Verify the exact LF snapshot before reading any public scoring examples."""
    data = (_reference_dir(directory) / "advisories.json").read_bytes()
    if sha256(data).hexdigest() != PUBLIC_DIGEST:
        raise ValueError("Unexpected public advisory snapshot digest")
    return data
