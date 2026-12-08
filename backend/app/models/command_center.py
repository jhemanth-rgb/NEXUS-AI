"""Pydantic models for Phase 2 backend intelligence engines."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.models.architecture import (
    ArchitectureAnalysisResponse,
    ArchitectureSchema,
    CriticalityIndicator,
    DataClassification,
)

ProvenanceType = Literal["COMPUTED", "SIMULATED", "OBSERVED", "NOT RUN"]
TimeRangeType = Literal["1H", "24H", "7D", "30D"]
SeverityType = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


class ResilienceResponse(BaseModel):
    """Computed survivability, containment, and recovery metrics for a workspace."""

    workspace_id: str
    time_range: TimeRangeType
    overall_score: float = Field(..., ge=0.0, le=100.0)
    containment_success: float = Field(..., ge=0.0, le=100.0)
    recovery_success: float = Field(..., ge=0.0, le=100.0)
    posture_label: Literal["RESILIENT", "ELEVATED GUARD", "CONTAINMENT ACTIVE"]
    blast_radius_reduction: float = Field(..., ge=0.0, le=100.0)
    quarantined_node_count: int
    active_spof_count: int
    provenance: ProvenanceType
    computed_at: str


class DefenseLayerItem(BaseModel):
    """Evaluated defense guardrail layer derived from topology and telemetry."""

    id: str
    name: str
    code: str
    effectiveness: float = Field(..., ge=0.0, le=100.0)
    inspected_count: int
    blocked_count: int
    status: Literal["HARDENED", "ENFORCING", "STRESSED"]
    policy_note: str
    evaluated_components: list[str]
    provenance: ProvenanceType


class DefenseLayersResponse(BaseModel):
    """Workspace defense layer evaluation response."""

    workspace_id: str
    layers: list[DefenseLayerItem]
    provenance: ProvenanceType
    computed_at: str


class AttackPressurePoint(BaseModel):
    """Time-bucketed telemetry counts across adversarial categories."""

    time: str
    prompt_injection: int
    tool_hijack: int
    shadow_exfil: int
    memory_poisoning: int


class AttackPressureTotals(BaseModel):
    """Aggregate telemetry totals over the requested time window."""

    total_events: int
    total_blocked: int
    block_rate_percent: float
    mean_containment_ms: float


class AttackPressureResponse(BaseModel):
    """Aggregated telemetry time-series response."""

    workspace_id: str
    time_range: TimeRangeType
    points: list[AttackPressurePoint]
    totals: AttackPressureTotals
    provenance: ProvenanceType


class IncidentItemResponse(BaseModel):
    """Persisted structural or security incident record."""

    id: str
    workspace_id: str
    severity: SeverityType
    title: str
    affected_component: str
    affected_node_id: str
    status: Literal["CONTAINED", "MITIGATED", "INVESTIGATING", "SIMULATED"]
    vector: str
    source_type: Literal["structural", "shadowleak", "whatif", "telemetry"]
    created_at: str
    resolved_at: str | None = None


class IncidentsResponse(BaseModel):
    """Workspace incidents list response."""

    workspace_id: str
    incidents: list[IncidentItemResponse]
    provenance: ProvenanceType


class RiskMatrixEntry(BaseModel):
    """Individual structural or incident risk item mapped into a 5x5 cell."""

    id: str
    title: str
    component: str
    component_id: str
    severity: SeverityType
    status: str


class RiskCellResponse(BaseModel):
    """A single coordinate cell in the 5x5 Impact x Likelihood matrix."""

    likelihood: int = Field(..., ge=1, le=5)
    impact: int = Field(..., ge=1, le=5)
    count: int
    score: int
    entries: list[RiskMatrixEntry]


class RiskMatrixResponse(BaseModel):
    """Graph- and incident-derived 5x5 risk matrix response."""

    workspace_id: str
    cells: list[RiskCellResponse]
    total_risks: int
    provenance: ProvenanceType
    computed_at: str


class ExplainableFinding(BaseModel):
    """Evidence-backed explainable security or simulation finding with deterministic rationale."""

    finding_id: str
    category: str
    severity: SeverityType
    evidence_strength: float = Field(..., ge=0.0, le=1.0)
    evidence_strength_label: Literal["HIGH", "MODERATE", "LIMITED"]
    evidence_note: str = Field(
        default=(
            "Deterministic structural evidence strength derived from declared topology, "
            "data classifications, and control metadata; not a statistical probability or proof of live exploit."
        )
    )
    evidence_formula: str
    data_at_risk: list[str] = Field(default_factory=list)
    origin: str
    affected_components: list[str] = Field(default_factory=list)
    propagation_or_flow_path: list[str] = Field(default_factory=list)
    trust_boundary_exit: str | None = None
    evidence_items: list[str] = Field(default_factory=list)
    reasoning: list[str] = Field(default_factory=list)
    recommended_mitigations: list[str] = Field(default_factory=list)
    provenance: ProvenanceType


class ShadowLeakVector(BaseModel):
    """Sensitive data flow or egress channel evaluated by ShadowLeak."""

    id: str
    channel: str
    source_agent: str
    path: list[str]
    leak_risk_percent: float = Field(..., ge=0.0, le=100.0)
    pii_classes: list[str]
    highest_classification: DataClassification
    reaches_external: bool
    status: Literal["FLAGGED", "GUARDED", "MASKED"]
    bridge_type: Literal["directed_flow", "read_then_exfiltrate", "ingress_context"] = "directed_flow"
    unprotected_hops: list[str] = Field(default_factory=list)
    mitigation_summary: str | None = None
    explanation: ExplainableFinding | None = None


class ShadowLeakScanResponse(BaseModel):
    """ShadowLeak privacy exposure evaluation response."""

    scan_id: str
    workspace_id: str
    overall_exposure_percent: float = Field(..., ge=0.0, le=100.0)
    flagged_count: int
    vectors: list[ShadowLeakVector]
    provenance: ProvenanceType
    scanned_at: str
    persisted: bool = True
    findings: list[ExplainableFinding] = Field(default_factory=list)
    suppressed_redundant_count: int = 0
    analysis_scope_note: str = (
        "Potential structural exposure derived from declared graph topology and metadata; "
        "does not assert observed runtime data leakage."
    )


class SimulationScenarioSpec(BaseModel):
    """Counterfactual simulation scenario derived from workspace topology."""

    id: str
    code: str
    name: str
    category: Literal["compromise", "privilege_escalation", "memory_poisoning", "egress_breach"]
    target_node_id: str
    target_node_label: str
    summary: str
    expected_impact: str
    affected_layer_id: str


class CascadeComponentImpact(BaseModel):
    """Hop-attenuated counterfactual cascade impact on an individual architecture component."""

    node_id: str
    node_name: str
    node_type: str
    hop_distance: int
    propagated_impact_score: float = Field(..., ge=0.0, le=100.0)
    consequence_type: Literal[
        "DIRECT_COMPROMISE",
        "SENSITIVE_DATA_EXPOSURE",
        "DOWNSTREAM_DEGRADATION",
        "CONTAINED_BY_CONTROL",
    ]
    attenuating_controls: list[str] = Field(default_factory=list)
    propagation_path: list[str] = Field(default_factory=list)


class DefenseLayerStressDetail(BaseModel):
    """Scenario-specific counterfactual stress applied to a defense layer."""

    layer_id: str
    layer_name: str
    stress_penalty: float
    stressed_effectiveness: float
    reason: str


class MitigationRecommendation(BaseModel):
    """Counterfactually verified mitigation ranked by measurable resilience/exposure improvement."""

    rank: int
    action: str
    target_component: str
    estimated_resilience_gain: float
    estimated_exposure_reduction: float
    rationale: str


class WhatIfDelta(BaseModel):
    """Quantitative before/after graph & posture deltas from a WhatIf counterfactual run."""

    baseline_max_blast_radius: float
    counterfactual_max_blast_radius: float
    blast_radius_delta: float
    baseline_resilience_score: float
    counterfactual_resilience_score: float
    resilience_delta: float
    containment_delta: float
    recovery_delta: float
    privacy_exposure_delta: float
    newly_critical_components: list[str]
    newly_exposed_sensitive_paths: list[str]
    affected_layer_id: str
    baseline_target_blast_radius: float = 0.0
    counterfactual_target_blast_radius: float = 0.0
    target_blast_radius_delta: float = 0.0
    baseline_mean_blast_radius: float = 0.0
    counterfactual_mean_blast_radius: float = 0.0
    mean_blast_radius_delta: float = 0.0
    cascading_affected_count: int = 0
    exposed_trust_boundaries_count: int = 0


class WhatIfSimulationResponse(BaseModel):
    """Full counterfactual WhatIf simulation execution output."""

    simulation_id: str
    workspace_id: str
    scenario: SimulationScenarioSpec
    delta: WhatIfDelta
    baseline_node_count: int
    counterfactual_critical_components: list[str]
    counterfactual_spofs: list[str]
    quarantined_nodes_applied: list[str]
    provenance: Literal["SIMULATED"]
    executed_at: str
    cascade_formula: str = ""
    cascade_impacts: list[CascadeComponentImpact] = Field(default_factory=list)
    defense_layer_stresses: list[DefenseLayerStressDetail] = Field(default_factory=list)
    ranked_mitigations: list[MitigationRecommendation] = Field(default_factory=list)
    explanation: ExplainableFinding | None = None


class WorkspaceSummaryItem(BaseModel):
    """Workspace descriptor returned by workspace listing endpoints."""

    id: str
    name: str
    environment: str
    node_count: int
    edge_count: int
    quarantined_count: int
    criticality_max: CriticalityIndicator | None = None


class WorkspacesListResponse(BaseModel):
    """List of available persisted workspaces."""

    workspaces: list[WorkspaceSummaryItem]


class WorkspaceArchitectureResponse(BaseModel):
    """Workspace topology, quarantine list, and effective NetworkX structural analysis."""

    workspace_id: str
    name: str
    environment: str
    architecture: ArchitectureSchema
    quarantined_node_ids: list[str]
    effective_analysis: ArchitectureAnalysisResponse
    latest_saved_analysis_id: str | None = None
    latest_saved_at: str | None = None


class QuarantineRequest(BaseModel):
    """Request body to isolate or release a node in a workspace."""

    isolated: bool
    reason: str = Field(default="", max_length=500)

    @field_validator("reason")
    @classmethod
    def strip_reason(cls, value: str) -> str:
        return value.strip()


class QuarantineResponse(BaseModel):
    """Updated quarantine state and recalculated structural posture."""

    workspace_id: str
    node_id: str
    isolated: bool
    quarantined_node_ids: list[str]
    effective_analysis: ArchitectureAnalysisResponse
    resilience: ResilienceResponse


class DefenseLayerUpdateRequest(BaseModel):
    """Request body to update a defense layer's policy note."""

    policy_note: str = Field(..., min_length=1, max_length=500)

    @field_validator("policy_note")
    @classmethod
    def reject_blank_policy_note(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("policy_note must not be blank.")
        return stripped


class TelemetryEventRequest(BaseModel):
    """Request body to record an adversarial telemetry event."""

    category: Literal[
        "prompt_injection",
        "tool_hijack",
        "shadow_exfil",
        "memory_poisoning",
    ]
    blocked: bool
    containment_ms: float = Field(default=0.0, ge=0.0, le=300_000.0)
    source_node_id: str | None = Field(default=None, min_length=1, max_length=128)
    target_node_id: str | None = Field(default=None, min_length=1, max_length=128)
    timestamp: str | None = Field(default=None, max_length=64)

    @field_validator("timestamp")
    @classmethod
    def validate_iso_timestamp(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("timestamp must be a valid ISO-8601 datetime string.") from exc
        if parsed.year < 2000 or parsed.year > 2100:
            raise ValueError("timestamp year must fall between 2000 and 2100.")
        return value


class TelemetryEventCreatedResponse(BaseModel):
    """Confirmation payload after recording a telemetry event."""

    event_id: int
    workspace_id: str
    category: str
    blocked: bool


class IncidentStatusUpdateRequest(BaseModel):
    """Request body to transition an incident status."""

    status: Literal["CONTAINED", "MITIGATED", "INVESTIGATING"]


class WhatIfRunRequest(BaseModel):
    """Request body to execute a WhatIf counterfactual simulation."""

    scenario_id: str | None = Field(default=None, min_length=1, max_length=128)
    target_node_id: str | None = Field(default=None, min_length=1, max_length=128)


class WhatIfScenariosResponse(BaseModel):
    """Available counterfactual simulation scenarios for a workspace."""

    workspace_id: str
    scenarios: list[SimulationScenarioSpec]


class WhatIfActiveResponse(BaseModel):
    """Current active counterfactual simulation state for a workspace."""

    workspace_id: str
    active: bool
    simulation: WhatIfSimulationResponse | None = None


class WhatIfClearResponse(BaseModel):
    """Confirmation payload after clearing an active simulation."""

    workspace_id: str
    cleared: bool
    message: str


class WorkspaceOverviewResponse(BaseModel):
    """Aggregated backend-computed workspace command center snapshot."""

    workspace_id: str
    name: str
    environment: str
    time_range: TimeRangeType
    quarantined_node_ids: list[str]
    effective_analysis: ArchitectureAnalysisResponse
    resilience: ResilienceResponse
    defense_layers: DefenseLayersResponse
    attack_pressure: AttackPressureResponse
    incidents: IncidentsResponse
    risk_matrix: RiskMatrixResponse
    shadowleak: ShadowLeakScanResponse
    active_simulation: WhatIfSimulationResponse | None = None

