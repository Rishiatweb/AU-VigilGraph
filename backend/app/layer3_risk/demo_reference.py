"""Offline scoring examples and the independent FinBank T1 scenario."""

from datetime import date
from hashlib import sha256
from os import environ
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

TWIN = Path(environ.get("TWIN_DIR", Path(__file__).resolve().parents[3] / "demo_twin"))
REFERENCE = TWIN / "reference"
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


def load_scenario(directory: Path = REFERENCE) -> DemoAdvisory:
    return DemoAdvisory.model_validate_json((directory / "t1_scenario.json").read_bytes())


def public_example_bytes(directory: Path = REFERENCE) -> bytes:
    """Verify the exact LF snapshot before reading any public scoring examples."""
    data = (directory / "advisories.json").read_bytes()
    if sha256(data).hexdigest() != PUBLIC_DIGEST:
        raise ValueError("Unexpected public advisory snapshot digest")
    return data
