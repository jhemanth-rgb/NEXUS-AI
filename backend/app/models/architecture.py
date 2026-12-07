"""Pydantic schemas for AI architecture definitions and structural analysis outputs."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

NodeType = Literal[
    "orchestrator",
    "agent",
    "llm",
    "api",
    "database",
    "vector_database",
    "external_tool",
    "memory",
]

TrustLevel = Literal["untrusted", "low", "medium", "high", "privileged"]

DataClassification = Literal["public", "internal", "confidential", "pii", "secret"]

CriticalityIndicator = Literal["critical", "high", "medium", "low"]


class ArchitectureNode(BaseModel):
    """A single component within an AI agent system architecture."""

    id: str = Field(..., min_length=1, description="Unique node identifier.")
    name: str = Field(..., min_length=1, description="Human-readable component name.")
    type: NodeType = Field(..., description="Component architectural role.")
    trust_level: TrustLevel = Field(..., description="Assigned trust tier for this component.")
    permissions: list[str] = Field(
        default_factory=list,
        description="Declared capability or permission scopes.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional structural or deployment metadata.",
    )

    @field_validator("id", "name")
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty or whitespace only.")
        return stripped


class ArchitectureEdge(BaseModel):
    """A directed dependency or data-flow link between two architecture nodes."""

    source: str = Field(..., min_length=1, description="Origin node ID.")
    target: str = Field(..., min_length=1, description="Destination node ID.")
    relationship: str = Field(..., min_length=1, description="Interaction or dependency type.")
    data_classification: DataClassification = Field(
        ...,
        description="Highest data sensitivity carried across this edge.",
    )
    trust_boundary_crossing: bool = Field(
        ...,
        description="Whether this edge crosses a declared trust boundary.",
    )

    @field_validator("source", "target", "relationship")
    @classmethod
    def reject_blank_edge_strings(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Edge field must not be empty or whitespace only.")
        return stripped


class ArchitectureSchema(BaseModel):
    """Validated JSON architecture specification for graph intelligence analysis."""

    architecture_id: str = Field(
        default="arch-custom",
        min_length=1,
        description="Unique identifier for the architecture specification.",
    )
    name: str = Field(..., min_length=1, description="Architecture display name.")
    version: str = Field(default="1.0.0", min_length=1, description="Schema or model version.")
    description: str = Field(default="", description="Summary of the multi-agent architecture.")
    nodes: list[ArchitectureNode] = Field(
        ...,
        min_length=1,
        description="List of components in the architecture.",
    )
    edges: list[ArchitectureEdge] = Field(
        default_factory=list,
        description="Directed edges connecting architecture nodes.",
    )

    @field_validator("architecture_id", "name", "version")
    @classmethod
    def reject_blank_arch_strings(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty or whitespace only.")
        return stripped

    @model_validator(mode="after")
    def validate_graph_integrity(self) -> ArchitectureSchema:
        seen_ids: set[str] = set()
        duplicate_ids: list[str] = []

        for node in self.nodes:
            if node.id in seen_ids:
                duplicate_ids.append(node.id)
            seen_ids.add(node.id)

        if duplicate_ids:
            unique_dups = sorted(set(duplicate_ids))
            raise ValueError(f"Duplicate node IDs are not permitted: {unique_dups}")

        invalid_references: list[str] = []
        for idx, edge in enumerate(self.edges):
            if edge.source not in seen_ids:
                invalid_references.append(f"edges[{idx}].source='{edge.source}'")
            if edge.target not in seen_ids:
                invalid_references.append(f"edges[{idx}].target='{edge.target}'")

        if invalid_references:
            raise ValueError(
                f"Edges reference unknown node IDs: {', '.join(invalid_references)}"
            )

        return self


class HealthResponse(BaseModel):
    """API health status payload."""

    status: Literal["ok"]
    service: str
    version: str
    graph_engine: str


class ValidationResponse(BaseModel):
    """Response returned by the architecture validation endpoint."""

    valid: bool
    architecture_id: str
    architecture_name: str
    node_count: int
    edge_count: int
    warnings: list[str]
    message: str


class ComponentAnalysis(BaseModel):
    """Structural graph metrics computed for an individual component."""

    id: str
    name: str
    type: NodeType
    trust_level: TrustLevel
    in_degree: int
    out_degree: int
    direct_dependencies: list[str]
    direct_dependents: list[str]
    upstream_dependencies: list[str]
    downstream_dependencies: list[str]
    downstream_component_count: int
    reachable_sensitive_destinations: list[str]
    is_single_point_of_failure: bool
    criticality_indicator: CriticalityIndicator


class BlastRadiusResult(BaseModel):
    """Structural downstream impact radius if a component fails or is compromised."""

    component_id: str
    component_name: str
    component_type: NodeType
    downstream_component_count: int
    downstream_components: list[str]
    architecture_reach_percent: float
    reachable_sensitive_destinations: list[str]
    crosses_trust_boundary: bool
    structural_blast_radius_score: float


class TrustBoundaryCrossing(BaseModel):
    """Edge crossing declared or inferred trust boundaries."""

    source: str
    source_name: str
    source_trust_level: TrustLevel
    target: str
    target_name: str
    target_trust_level: TrustLevel
    relationship: str
    data_classification: DataClassification
    declared_crossing: bool
    inferred_trust_delta: bool
    crossing_direction: Literal["privilege_escalation", "downward_delegation", "peer_zone_crossing"]


class SensitiveDataFlowPath(BaseModel):
    """Directed path carrying confidential, PII, or secret classifications."""

    path: list[str]
    path_names: list[str]
    classifications: list[DataClassification]
    highest_classification: DataClassification
    crosses_trust_boundary: bool
    reaches_external_or_low_trust: bool


class ReachabilitySummary(BaseModel):
    """Graph-level reachability metrics from entry components."""

    entry_nodes: list[str]
    sink_nodes: list[str]
    is_weakly_connected: bool
    has_cycles: bool
    connected_components_count: int
    reachable_from_entries: dict[str, list[str]]


class ArchitectureSummary(BaseModel):
    """High-level structural characterization of the analyzed architecture."""

    architecture_id: str
    name: str
    version: str
    description: str
    node_types_distribution: dict[str, int]
    classification_distribution: dict[str, int]
    trust_boundary_crossing_count: int
    sensitive_flow_path_count: int
    single_point_of_failure_count: int
    max_blast_radius_score: float


class ArchitectureAnalysisResponse(BaseModel):
    """Complete response returned by the Architecture Intelligence Engine."""

    analysis_scope: str
    architecture_summary: ArchitectureSummary
    node_count: int
    edge_count: int
    component_analysis: list[ComponentAnalysis]
    critical_components: list[str]
    single_points_of_failure: list[str]
    reachability_summary: ReachabilitySummary
    blast_radius_results: list[BlastRadiusResult]
    trust_boundary_crossings: list[TrustBoundaryCrossing]
    sensitive_data_flow_paths: list[SensitiveDataFlowPath]
    analysis_warnings: list[str]
