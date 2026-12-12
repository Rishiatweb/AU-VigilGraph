from enum import Enum
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Confidence = Annotated[float, Field(strict=True, ge=0, le=1)]


class EvidenceStatus(str, Enum):
    observed = "Observed"
    inferred = "Inferred"
    verified = "Verified"


class Provenance(Contract):
    evidence_id: Text
    source: Text
    collected_at: AwareDatetime
    confidence: Confidence
    evidence_status: EvidenceStatus


class TemporalFields(Contract):
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    valid_from: AwareDatetime
    valid_to: AwareDatetime | None = None
    content_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
