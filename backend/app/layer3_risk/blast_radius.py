"""Normalized degree in the supplied graph snapshot (proposal 3.5 baseline)."""

from app.schemas import CyElements


def blast_radius(graph: CyElements) -> dict[str, float]:
    """Count distinct neighbours in either direction, excluding self loops.

    Degree is local to the snapshot. All leaves in a star receive 1/(N-1),
    so this baseline cannot distinguish their downstream business impact.
    """
    neighbours = {node.data.id: set() for node in graph.nodes}
    for edge in graph.edges:
        a, b = edge.data.source, edge.data.target
        if a not in neighbours or b not in neighbours:
            raise ValueError(f"Missing endpoint for edge {edge.data.id}")
        if a != b:
            neighbours[a].add(b)
            neighbours[b].add(a)
    denominator = max(len(neighbours) - 1, 1)
    return {key: len(adjacent) / denominator for key, adjacent in neighbours.items()}
