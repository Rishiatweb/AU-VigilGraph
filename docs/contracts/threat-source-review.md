# Threat source review contract

This is a synthetic, offline proposal for joint review under [issue #67](https://github.com/Rishiatweb/AU-VigilGraph/issues/67). It does not approve or connect a real threat source. Dev A should review the source allowlist, freshness and retention periods, and analyst decision fields before any real-source import is proposed.

## Current fixture boundary

`assess_sources` accepts the synthetic FinBank scan and typed notices from `demo_twin/demo_notices.json`. The source and claimed original source must match this exact mapping:

| Fixture source | Allowed original source | Meaning in the fixture |
| --- | --- | --- |
| `demo-bulletin` | `demo-bulletin` | First synthetic origin |
| `demo-digest` | `demo-bulletin` | Syndicated copy, still the first origin |
| `demo-review` | `demo-review` | Second synthetic origin |

These labels exercise deduplication. They do not prove that two real publishers are independent. Unknown sources, extra fields, non-synthetic notices and mismatched source claims fail validation. The helper makes no network requests and adds no notices to PostgreSQL or Neo4j.

## Proposed review windows

The replay requires an explicit timezone-aware `as_of` timestamp. A report is current through day 7, stale after day 7 through day 30, and expired after day 30. Future-dated reports are rejected. Exact duplicate evidence IDs collapse to one record. Conflicting content under one evidence ID is rejected. Expired report details are excluded from the result and only an aggregate count remains.

These periods are provisional demo values. The source fixture itself is versioned synthetic data, so this helper's output filtering is not a storage-retention service. Any real collection path needs a separately agreed deletion and retention mechanism.

## Review and evidence meanings

A report and a direct observed T1 relationship can produce a review lead. Two current fixture origin labels produce a `corroborated` status for testing only. Stale reports do not count as current origins. A lead, including a synthetic multi-origin lead, does not establish causation or change finding severity.

Analyst decisions are a separate, transient input keyed by vendor and event. `confirmed`, `dismissed`, and `needs_more_evidence` require an analyst ID and timezone-aware decision time. A missing decision remains `pending`. The decision contract is not persisted and cannot change an observation, finding or risk score.

## Example replay

From `backend/`, run:

```sh
python -m app.layer3_ai.lead_review
```

This prints the original correlation fixture. The review-window contract can be exercised from Python with an explicit `as_of` timestamp:

```python
from datetime import datetime, timezone
from pathlib import Path
from pydantic import TypeAdapter
from app.layer3_ai.lead_review import Notice, assess_sources
from app.schemas import ObservationBatch

twin = Path("../demo_twin")
batch = ObservationBatch.model_validate_json((twin / "snapshot_t1_baseline.json").read_bytes())
notices = TypeAdapter(list[Notice]).validate_json((twin / "demo_notices.json").read_bytes())
review = assess_sources(batch, notices, as_of=datetime(2026, 12, 18, tzinfo=timezone.utc))
print(review.model_dump_json(indent=2))
```

The explicit replay time keeps the example deterministic and separate from wall-clock time. No raw external reports or credentials belong in this fixture or its output.
