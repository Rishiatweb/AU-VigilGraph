"""Join the fictional T1 login script to its fixed demo scoring scenario."""

from dataclasses import dataclass

from app.layer3_risk.demo_reference import DemoAdvisory, load_scenario
from app.schemas import EdgeType, NodeLabel, ObservationBatch
from app.schemas.nodes import normalise_cpe


@dataclass(frozen=True)
class ScenarioMatch:
    asset: str
    advisory: DemoAdvisory
    evidence_ids: tuple[str, ...]

    @property
    def cvss_severity(self) -> str:
        """CVSS v3 base severity, separate from the composite asset risk."""
        value = self.advisory.cvss_score
        if value == 0:
            return "None"
        if value < 4:
            return "Low"
        if value < 7:
            return "Medium"
        return "High" if value < 9 else "Critical"


def match_t1_script(batch: ObservationBatch) -> ScenarioMatch | None:
    """Join a twin component to its host, retaining each supporting artefact once.

    New software links use RUNS_TECH. T1 also permits the legacy LOADS_SCRIPT
    link to Technology. A vendor origin alone says nothing about the product.
    """
    scenario = load_scenario()
    host = "login.finbank-demo.internal"
    components = set()
    links = set()
    for obs in batch.observations:
        if obs.source != "twin" or obs.evidence_status != "Observed" or not obs.confidence:
            continue
        if obs.kind == "node" and obs.label == NodeLabel.TECHNOLOGY:
            if normalise_cpe(obs.key) != scenario.technology_key:
                continue
            identity = tuple(str(obs.properties.get(k, "")).strip().lower()
                             for k in ("vendor", "product", "version"))
            if identity == ("finbank_demo", "ui_components", "1.0"):
                components.add(obs.evidence_id)
        edge = obs.edge
        if (edge and edge.type in (EdgeType.RUNS_TECH, EdgeType.LOADS_SCRIPT)
                and edge.from_label == NodeLabel.SUBDOMAIN and edge.from_key == host
                and edge.to_label == NodeLabel.TECHNOLOGY
                and normalise_cpe(edge.to_key) == scenario.technology_key):
            links.add(obs.evidence_id)
    if not components or not links:
        return None
    return ScenarioMatch(host, scenario, tuple(sorted(components | links)))
