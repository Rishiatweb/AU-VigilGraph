from typing import Literal

from .common import Contract, Text


EdgeType = Literal[
    "OWNS", "RESOLVES_TO", "CNAME_DELEGATES", "EXPOSES_API", "RUNS_TECH",
    "AFFECTED_BY", "PROTECTED_BY", "DEPENDS_ON", "LOADS_SCRIPT", "AUTHENTICATES_VIA",
]


class Edge(Contract):
    type: EdgeType
    from_key: Text
    to_key: Text
