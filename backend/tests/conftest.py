"""Shared fixtures. Integration tests run only against the throwaway test databases."""

from __future__ import annotations

import os

import pytest

TEST_NEO4J_URI = os.environ.get("VIGIL_TEST_NEO4J_URI", "bolt://127.0.0.1:7688")
TEST_NEO4J_PASSWORD = os.environ.get("VIGIL_TEST_NEO4J_PASSWORD", "vigilgraph-test")
TEST_DATABASE_URL = os.environ.get(
    "VIGIL_TEST_DATABASE_URL", "postgresql://vigil_test:vigil-test@127.0.0.1:5434/vigilgraph_test"
)


def _endpoint(url: str) -> str:
    """host:port/db part of a connection URL, for comparing targets."""
    return url.split("@")[-1].split("://")[-1]


@pytest.fixture
def test_stack():
    """Graph + evidence store on the test databases, wiped before each test.

    Refuses to run if the test targets resolve to the application's configured databases,
    so a mis-set environment can never wipe seeded demo data.
    """
    from app.config import get_settings
    from app.layer1_osint.worker import register_manifest
    from app.layer2_graph.evidence_store import EvidenceStore
    from app.layer2_graph.neo4j_client import GraphClient

    settings = get_settings()
    if _endpoint(TEST_NEO4J_URI) == _endpoint(settings.neo4j_uri) or \
            _endpoint(TEST_DATABASE_URL) == _endpoint(settings.database_url):
        pytest.fail("integration test databases must differ from the application databases; refusing to wipe")

    graph = GraphClient(TEST_NEO4J_URI, "neo4j", TEST_NEO4J_PASSWORD)
    graph.apply_constraints(settings.constraints_file)
    store = EvidenceStore(TEST_DATABASE_URL)
    store.ensure_schema()
    graph.wipe()
    store.wipe()
    manifest_id = register_manifest(settings.twin_dir / "signed_manifest.json", store, settings.trusted_keys)
    yield graph, store, manifest_id
    graph.close()


@pytest.fixture
def anyio_backend():
    """Async tests run on asyncio only (the app does; trio is not a dependency)."""
    return "asyncio"
