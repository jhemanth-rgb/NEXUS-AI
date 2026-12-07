"""Unit tests for Pydantic architecture schema validation."""

import pytest
from pydantic import ValidationError

from app.models.architecture import ArchitectureSchema
from app.services.sample_loader import load_sample_architecture


def test_sample_architecture_is_valid() -> None:
    arch = load_sample_architecture()
    assert arch.architecture_id == "arch-enterprise-copilot-mesh"
    assert len(arch.nodes) == 8
    assert len(arch.edges) == 10


def test_duplicate_node_ids_rejected() -> None:
    payload = {
        "name": "Duplicate Node Architecture",
        "nodes": [
            {
                "id": "agent-1",
                "name": "Agent One",
                "type": "agent",
                "trust_level": "medium",
            },
            {
                "id": "agent-1",
                "name": "Agent Duplicate",
                "type": "agent",
                "trust_level": "low",
            },
        ],
        "edges": [],
    }
    with pytest.raises(ValidationError, match="Duplicate node IDs"):
        ArchitectureSchema.model_validate(payload)


def test_invalid_edge_source_reference_rejected() -> None:
    payload = {
        "name": "Missing Source Node",
        "nodes": [
            {
                "id": "orchestrator",
                "name": "Orchestrator",
                "type": "orchestrator",
                "trust_level": "privileged",
            }
        ],
        "edges": [
            {
                "source": "non-existent-api",
                "target": "orchestrator",
                "relationship": "invokes",
                "data_classification": "internal",
                "trust_boundary_crossing": True,
            }
        ],
    }
    with pytest.raises(ValidationError, match="unknown node IDs"):
        ArchitectureSchema.model_validate(payload)


def test_invalid_edge_target_reference_rejected() -> None:
    payload = {
        "name": "Missing Target Node",
        "nodes": [
            {
                "id": "orchestrator",
                "name": "Orchestrator",
                "type": "orchestrator",
                "trust_level": "privileged",
            }
        ],
        "edges": [
            {
                "source": "orchestrator",
                "target": "ghost-db",
                "relationship": "queries",
                "data_classification": "pii",
                "trust_boundary_crossing": True,
            }
        ],
    }
    with pytest.raises(ValidationError, match="unknown node IDs"):
        ArchitectureSchema.model_validate(payload)


def test_invalid_node_type_and_classification_rejected() -> None:
    payload = {
        "name": "Invalid Enum Values",
        "nodes": [
            {
                "id": "n1",
                "name": "Unknown Node",
                "type": "quantum_router",
                "trust_level": "high",
            }
        ],
        "edges": [],
    }
    with pytest.raises(ValidationError):
        ArchitectureSchema.model_validate(payload)

    bad_edge_payload = {
        "name": "Invalid Classification",
        "nodes": [
            {"id": "n1", "name": "Gateway", "type": "api", "trust_level": "low"},
            {"id": "n2", "name": "DB", "type": "database", "trust_level": "high"},
        ],
        "edges": [
            {
                "source": "n1",
                "target": "n2",
                "relationship": "reads",
                "data_classification": "top_secret_ultra",
                "trust_boundary_crossing": True,
            }
        ],
    }
    with pytest.raises(ValidationError):
        ArchitectureSchema.model_validate(bad_edge_payload)
