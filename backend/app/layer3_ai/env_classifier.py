"""Offline environment baseline for structured asset observations."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.schemas import Environment, EvidenceStatus, NodeLabel, NodeRef, Observation, REASONING_SOURCES

TOKENS = {
    "prod": Environment.PRODUCTION, "production": Environment.PRODUCTION,
    "uat": Environment.UAT, "staging": Environment.UAT, "stg": Environment.UAT,
    "qa": Environment.QA,
    "dev": Environment.DEVELOPMENT, "development": Environment.DEVELOPMENT,
    "test": Environment.TESTING, "testing": Environment.TESTING,
    "preview": Environment.DEVELOPMENT,
    "sandbox": Environment.SANDBOX,
}


@dataclass(frozen=True)
class EnvironmentResult:
    environment: Environment
    confidence: float
    matched_rules: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    evidence_status: EvidenceStatus = EvidenceStatus.INFERRED
    rule_version: str = "environment-rules/1.2"


def classify_environment(
    asset: NodeRef, observations: Iterable[Observation], *, in_scope: bool = False
) -> EnvironmentResult:
    """Use explicit markers first. Only confirmed in-scope hosts get a weak default. Confidence is an uncalibrated heuristic.

    Each source can supply a marker once. The strongest match determines
    confidence. Conflicting environments always require review.
    """
    matches: set[Environment] = set()
    reasons: set[str] = set()
    evidence: set[str] = set()
    confidence = 0.0
    fallback: dict[str, float] = {}
    for obs in observations:
        if obs.kind != "node" or (obs.label, obs.key) != (asset.label, asset.key):
            continue
        if obs.source in REASONING_SOURCES or obs.evidence_status == EvidenceStatus.INFERRED:
            continue
        if obs.confidence == 0:
            continue

        # Whitelist input fields to keep twin labels and previous predictions out.
        page = obs.properties
        if asset.label == NodeLabel.ROOT_DOMAIN:
            # RootDomain has no top-level page fields in the observation contract.
            page = page.get("attributes") or {}
            if not isinstance(page, dict):
                page = {}
        title = page.get("page_title")
        fields = {"page_title": (title if isinstance(title, str) else "", 0.7)}
        if asset.label in (NodeLabel.SUBDOMAIN, NodeLabel.ROOT_DOMAIN):
            fields["hostname"] = (asset.key, 0.9)
            if in_scope:
                fallback[obs.evidence_id] = max(fallback.get(obs.evidence_id, 0.0), obs.confidence)
        elif asset.label == NodeLabel.API_ENDPOINT:
            fields["hostname"] = (urlsplit(asset.key).hostname or "", 0.9)
        headers = page.get("security_headers")
        for name, value in (headers.items() if isinstance(headers, dict) else ()):
            if isinstance(value, str) and name.lower() in {"x-environment", "x-app-environment"}:
                fields[name.lower()] = (value, 0.8)

        for field, (value, weight) in fields.items():
            for token in re.findall("[a-z0-9]+", value.lower()):
                marker = token.rstrip("0123456789")
                if marker in TOKENS:
                    matches.add(TOKENS[marker])
                    reasons.add(f"{field}={token}")
                    evidence.add(obs.evidence_id)
                    confidence = max(confidence, weight * obs.confidence)

    if len(matches) == 1:
        environment = next(iter(matches))
    elif not matches and fallback:
        environment = Environment.PRODUCTION
        confidence = 0.3 * max(fallback.values())
        reasons.add("in_scope_host_default")
        evidence.update(fallback)
    else:
        environment = Environment.UNKNOWN
        confidence = 0.0
        reasons.add("conflicting_markers" if matches else "no_explicit_marker")
    return EnvironmentResult(environment, confidence, tuple(sorted(reasons)), tuple(sorted(evidence)))
