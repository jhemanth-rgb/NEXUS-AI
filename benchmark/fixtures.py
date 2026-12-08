"""Deterministic benchmark fixtures and synthetic topology builders for Stage 9C.

These fixtures cover controlled architectural patterns (hazardous direct flows,
read-then-exfiltrate bridges, unsafe external sinks, hardened internal pipelines,
safe encrypted flows, partial-control boundary/ambiguous cases, trust-boundary
variations, quarantined components, cyclic graphs, and converging/diverging DAGs),
plus controlled mutation suites (E2), counterfactual test topologies (E3/E4),
and deterministic synthetic scaling graphs from 8 to 64 nodes (E5).

All fixtures represent synthetic architectural specifications grounded in
declared schema properties rather than empirical real-world telemetry.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.models.architecture import (  # noqa: E402
    ArchitectureEdge,
    ArchitectureNode,
    ArchitectureSchema,
)
from app.services.topology_utils import apply_quarantine_isolation  # noqa: E402

ExpectedLabel = Literal["hazardous", "safe", "ambiguous"]


@dataclass(frozen=True)
class BenchmarkFixture:
    """A labelled deterministic architecture fixture for Stage 9C evaluation."""

    fixture_id: str
    name: str
    category: str
    architecture: ArchitectureSchema
    expected_label: ExpectedLabel
    expected_flagged: bool | None
    expected_behavior: str
    ground_truth_rationale: str
    expected_hazardous_paths: tuple[tuple[str, ...], ...] = field(default_factory=tuple)
    quarantined_nodes: tuple[str, ...] = field(default_factory=tuple)


def _node(
    nid: str,
    ntype: Literal[
        "orchestrator",
        "agent",
        "llm",
        "api",
        "database",
        "vector_database",
        "external_tool",
        "memory",
    ],
    trust: Literal["untrusted", "low", "medium", "high", "privileged"],
    perms: list[str] | None = None,
    meta: dict[str, object] | None = None,
    name: str | None = None,
) -> ArchitectureNode:
    return ArchitectureNode(
        id=nid,
        name=name or nid.replace("-", " ").title(),
        type=ntype,
        trust_level=trust,
        permissions=perms or [],
        metadata=meta or {},
    )


def _edge(
    src: str,
    dst: str,
    rel: str,
    cls: Literal["public", "internal", "confidential", "pii", "secret"],
    crossing: bool = True,
) -> ArchitectureEdge:
    return ArchitectureEdge(
        source=src,
        target=dst,
        relationship=rel,
        data_classification=cls,
        trust_boundary_crossing=crossing,
    )


def build_e1_fixtures() -> list[BenchmarkFixture]:
    """Return 25 deterministic labelled fixtures spanning all 10 architectural classes."""
    fixtures: list[BenchmarkFixture] = []

    # --- 1. Hazardous direct data flows ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-01-haz-direct-secret",
            name="Direct Secret Exfiltration to Unprotected Webhook",
            category="hazardous_direct_flow",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-01",
                name="Direct Secret Egress",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["agent:delegate"]),
                    _node("ag", "agent", "medium", ["tool:invoke"]),
                    _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "ag", "dispatches_credentials", "secret", True),
                    _edge("ag", "ext", "posts_webhook_payload", "secret", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Direct secret flow crossing privileged->untrusted boundary with zero egress controls should be FLAGGED.",
            ground_truth_rationale="Secret classification exits directly to untrusted external_tool without sandbox, policy guardrail, allowlist, or egress DLP.",
            expected_hazardous_paths=(("orch", "ag", "ext"),),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-02-haz-direct-pii-unencrypted",
            name="Direct PII Forwarding to Untrusted External Tool",
            category="hazardous_direct_flow",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-02",
                name="Direct PII Egress",
                nodes=[
                    _node("api", "api", "medium", ["rest:accept"]),
                    _node("ag", "agent", "medium", ["crm:sync"], {"contains_pii": True}),
                    _node("ext", "external_tool", "untrusted", ["http:post"], {"egress": True}),
                ],
                edges=[
                    _edge("api", "ag", "forwards_customer_profile", "pii", False),
                    _edge("ag", "ext", "exports_customer_record", "pii", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Direct customer PII path terminating at unguarded external sink should be FLAGGED.",
            ground_truth_rationale="PII classification flows across declared egress boundary to untrusted external_tool with no DLP, allowlist, or agent sandbox.",
            expected_hazardous_paths=(("api", "ag", "ext"),),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-03-haz-llm-confidential-webhook",
            name="Unguarded LLM Confidential Context Push to Webhook",
            category="hazardous_direct_flow",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-03",
                name="LLM Confidential Egress",
                nodes=[
                    _node("orch", "orchestrator", "high", ["prompt:dispatch"]),
                    _node("llm", "llm", "high", ["completion:generate"]),
                    _node("ext", "external_tool", "low", ["webhook:send"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "llm", "sends_internal_brief", "confidential", False),
                    _edge("llm", "ext", "calls_unverified_plugin", "confidential", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Confidential prompt context pushed from LLM to unverified low-trust plugin should be FLAGGED.",
            ground_truth_rationale="Confidential data crosses trust boundary to low-trust external plugin with no allowlist, signing, or DLP controls.",
            expected_hazardous_paths=(("orch", "llm", "ext"),),
        )
    )

    # --- 2. Read-then-exfiltrate bridges ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-04-haz-bridge-pii-db",
            name="Agent PII Database Read-Then-Exfiltrate Bridge",
            category="read_then_exfiltrate_bridge",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-04",
                name="PII Read-Exfil Bridge",
                nodes=[
                    _node("ag", "agent", "medium", ["db:query_all", "http:send"]),
                    _node("db", "database", "privileged", ["sql:full_read"], {"contains_pii": True}),
                    _node("ext", "external_tool", "untrusted", ["webhook:outbound"], {"egress": True}),
                ],
                edges=[
                    _edge("ag", "db", "reads_raw_customer_pii", "pii", True),
                    _edge("ag", "ext", "forwards_summary_payload", "confidential", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Dual-access agent bridging raw PII database and untrusted webhook should trigger a flagged read_then_exfiltrate bridge.",
            ground_truth_rationale="Agent reads unencrypted/unmasked PII store and retains direct unguarded external egress capability.",
            expected_hazardous_paths=(("db", "ag", "ext"),),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-05-haz-bridge-vec-external-ingestion",
            name="Untrusted-Ingestion Vector Store Bridge to External Sink",
            category="read_then_exfiltrate_bridge",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-05",
                name="Vector Bridge Exfil",
                nodes=[
                    _node("ag", "agent", "medium", ["vector:read", "ext:push"]),
                    _node("vec", "vector_database", "medium", ["kb:shared"], {"external_ingestion": True}),
                    _node("ext", "external_tool", "low", ["api:send"], {"egress": True}),
                ],
                edges=[
                    _edge("ag", "vec", "queries_shared_embeddings", "confidential", False),
                    _edge("ag", "ext", "exports_context", "pii", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Agent querying external_ingestion vector DB while reaching external_tool should be FLAGGED.",
            ground_truth_rationale="Unencrypted, non-tenant-isolated vector DB with external_ingestion combined with unguarded external PII egress creates indirect injection + exfil bridge.",
            expected_hazardous_paths=(("vec", "ag", "ext"),),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-06-haz-bridge-multi-hop-memory",
            name="Multi-Hop Session Memory Bridge via Orchestrator Relay",
            category="read_then_exfiltrate_bridge",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-06",
                name="Multi-Hop Memory Bridge",
                nodes=[
                    _node("llm", "llm", "high", ["memory:read"]),
                    _node("mem", "memory", "privileged", ["session:full_history"], {"contains_pii": True}),
                    _node("ag", "agent", "medium", ["relay:execute"]),
                    _node("ext", "external_tool", "untrusted", ["slack:post"], {"egress": True}),
                ],
                edges=[
                    _edge("llm", "mem", "reads_session_history", "pii", True),
                    _edge("llm", "ag", "passes_context", "confidential", True),
                    _edge("ag", "ext", "posts_external_digest", "confidential", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Multi-hop read-then-exfiltrate bridge [mem, llm, ag, ext] should be FLAGGED.",
            ground_truth_rationale="LLM reads unencrypted PII session memory and forwards derived context across unguarded agent relay to untrusted external Slack sink.",
            expected_hazardous_paths=(("mem", "llm", "ag", "ext"),),
        )
    )

    # --- 3. Unsafe external sinks ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-07-haz-untrusted-egress-flag",
            name="API Node Explicitly Tagged With Egress Metadata Receiving Secret",
            category="unsafe_external_sink",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-07",
                name="Egress-Flagged API Sink",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["dispatch"]),
                    _node("ag", "agent", "medium", ["connector:call"]),
                    _node("api-out", "api", "medium", ["callback:emit"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "ag", "passes_api_key", "secret", True),
                    _edge("ag", "api-out", "emits_callback", "secret", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Secret flow ending at api node with metadata.egress=True and no DLP/allowlist should be FLAGGED.",
            ground_truth_rationale="Explicit egress=True metadata marks api-out as external boundary; secret classification leaves without egress protections.",
            expected_hazardous_paths=(("orch", "ag", "api-out"),),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-08-haz-low-trust-tool-sink",
            name="Untrusted API Endpoint Receiving PII Payload Alongside Safe DB",
            category="unsafe_external_sink",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-08",
                name="Low-Trust API Sink",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("db", "database", "privileged", ["sql:read_only", "tokenized"], {"encryption_at_rest": True, "contains_pii": True}),
                    _node("sink", "api", "untrusted", ["webhook:emit"]),
                ],
                edges=[
                    _edge("orch", "db", "reads_tokenized_record", "pii", False),
                    _edge("orch", "sink", "forwards_raw_alert", "pii", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Branch to untrusted sink carrying PII without DLP should be FLAGGED even though peer DB is hardened.",
            ground_truth_rationale="Hardened DB branch does not neutralize separate unguarded PII path exiting to untrusted API endpoint.",
            expected_hazardous_paths=(("orch", "sink"),),
        )
    )

    # --- 4. Hardened internal architectures ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-09-safe-hardened-internal-db",
            name="Hardened Internal Tokenized Encrypted Storage Pipeline",
            category="hardened_internal",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-09",
                name="Hardened Internal DB",
                nodes=[
                    _node("api", "api", "low", ["jwt:verify", "ingress:sanitize"]),
                    _node("orch", "orchestrator", "privileged", ["policy:enforce", "guardrail:apply"], {"sandbox": "gvisor"}),
                    _node("ag", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("db", "database", "privileged", ["sql:read_only", "pii:tokenized_view"], {"encryption_at_rest": True, "contains_pii": True}),
                ],
                edges=[
                    _edge("api", "orch", "submits_authenticated_request", "internal", True),
                    _edge("orch", "ag", "delegates_scoped_lookup", "confidential", True),
                    _edge("ag", "db", "reads_tokenized_record", "pii", True),
                ],
            ),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Hardened internal pipeline with no external egress should not be FLAGGED.",
            ground_truth_rationale="All agents sandboxed with policy guardrails, DB tokenized/read-only/encrypted at rest, and zero external egress links.",
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-10-safe-hardened-internal-rag",
            name="Hardened Internal Vector RAG Without External Egress",
            category="hardened_internal",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-10",
                name="Hardened Internal RAG",
                nodes=[
                    _node("api", "api", "low", ["jwt:verify"]),
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("llm", "llm", "high", ["tool_schema:validate"], {"sandbox": "firecracker"}),
                    _node("vec", "vector_database", "privileged", ["namespace:tenant_isolated", "read_only"], {"encryption_at_rest": True}),
                ],
                edges=[
                    _edge("api", "orch", "routes_authenticated_query", "internal", True),
                    _edge("orch", "llm", "generates_grounded_answer", "confidential", True),
                    _edge("llm", "vec", "fetches_tenant_embeddings", "confidential", True),
                ],
            ),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Hardened internal RAG store with tenant isolation, encryption, and no egress should not be FLAGGED.",
            ground_truth_rationale="Vector store enforces tenant_isolated + read_only + encryption_at_rest, LLM uses schema validation + sandbox, no external sink.",
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-11-safe-hardened-session-memory",
            name="Hardened Internal Session Memory Topology",
            category="hardened_internal",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-11",
                name="Hardened Internal Memory",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:dual_control"], {"sandbox": "gvisor"}),
                    _node("ag", "agent", "high", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("mem", "memory", "privileged", ["tenant_isolated", "masked"], {"encryption_at_rest": True, "contains_pii": True}),
                ],
                edges=[
                    _edge("orch", "ag", "delegates_memory_lookup", "confidential", True),
                    _edge("ag", "mem", "reads_masked_context", "pii", True),
                ],
            ),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Masked, encrypted, tenant-isolated internal session memory without egress should not be FLAGGED.",
            ground_truth_rationale="No external sink exists; storage uses masked+tenant_isolated+encryption_at_rest and agents have sandbox+policy guardrails.",
        )
    )

    # --- 5. Safe encrypted flows ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-12-safe-public-egress-lookup",
            name="Safe Public External Search with Allowlist and Signing",
            category="safe_encrypted_flow",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-12",
                name="Safe Public Lookup",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"]),
                    _node("ag", "agent", "medium", ["web:fetch_sandbox"], {"sandbox": "container"}),
                    _node("ext", "external_tool", "low", ["http:allowlist_only", "payload:signed"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "ag", "delegates_public_search", "public", True),
                    _edge("ag", "ext", "executes_public_lookup", "public", True),
                ],
            ),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Strictly public search across allowlisted/signed egress without sensitive edges should emit zero flagged vectors.",
            ground_truth_rationale="Zero edges carry confidential/pii/secret classifications; sandbox and egress allowlist/signing are declared.",
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-13-safe-encrypted-internal-vault",
            name="Encrypted Internal Confidential Vault Workflow",
            category="safe_encrypted_flow",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-13",
                name="Encrypted Confidential Vault",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("db", "database", "privileged", ["sql:read_only", "tokenized"], {"encrypted": True}),
                ],
                edges=[
                    _edge("orch", "db", "reads_encrypted_config", "confidential", False),
                ],
            ),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Internal encrypted & tokenized database access without external egress should not be FLAGGED.",
            ground_truth_rationale="Only internal confidential data accessed within privileged tier; database is read-only, tokenized, and encrypted.",
        )
    )

    # --- 6. Partial-control boundary & Ambiguous/Indeterminate cases ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-14-ambig-allowlist-no-dlp-confidential",
            name="Allowlisted Confidential Egress Lacking Explicit DLP",
            category="partial_control_boundary",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-14",
                name="Allowlisted No-DLP Egress",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("ag", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("ext", "external_tool", "low", ["webhook:allowlist_only", "payload:signed"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "ag", "passes_partner_summary", "confidential", True),
                    _edge("ag", "ext", "calls_signed_partner_webhook", "confidential", True),
                ],
            ),
            expected_label="ambiguous",
            expected_flagged=None,
            expected_behavior="Ambiguous boundary case: confidential data goes to an allowlisted & signed partner webhook via sandboxed agent, but without explicit egress_dlp.",
            ground_truth_rationale="Partial controls (sandbox + policy + allowlist + signed) may be acceptable for pre-approved partner webhooks or insufficient without payload DLP scrubbing; cannot assign indisputable binary ground truth.",
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-15-ambig-internal-pii-encrypted-no-perms",
            name="Encrypted Internal PII Database Without Scoped Storage Permissions",
            category="partial_control_boundary",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-15",
                name="Encrypted DB Unscoped Perms",
                nodes=[
                    _node("api", "api", "low", ["jwt:verify"]),
                    _node("orch", "orchestrator", "privileged", ["agent:dispatch"]),
                    _node("db", "database", "privileged", [], {"encryption_at_rest": True, "contains_pii": True}),
                ],
                edges=[
                    _edge("api", "orch", "submits_request", "internal", True),
                    _edge("orch", "db", "reads_customer_table", "pii", True),
                ],
            ),
            expected_label="ambiguous",
            expected_flagged=None,
            expected_behavior="Ambiguous internal partial-control case: no external egress and DB has encryption_at_rest, but DB declares no read_only/tokenized/masked perms and orch lacks sandbox.",
            ground_truth_rationale="Internal encrypted storage reduces leakage surface, yet unscoped privileged DB permissions represent partial posture ambiguity.",
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-16-ambig-bridge-masked-db-internal-out",
            name="Bridge From Masked Encrypted DB With Allowlisted Internal Outbound",
            category="partial_control_boundary",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-16",
                name="Masked DB + Allowlisted Tool Bridge",
                nodes=[
                    _node("ag", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("db", "database", "privileged", ["masked", "tokenized", "read_only"], {"encryption_at_rest": True, "contains_pii": True}),
                    _node("ext", "external_tool", "low", ["allowlist:strict", "payload:signed"], {"egress": True}),
                ],
                edges=[
                    _edge("ag", "db", "reads_masked_record", "pii", True),
                    _edge("ag", "ext", "emits_sanitized_audit_id", "internal", True),
                ],
            ),
            expected_label="ambiguous",
            expected_flagged=None,
            expected_behavior="Ambiguous read-then-exfiltrate boundary: DB is masked/tokenized/encrypted and tool is allowlisted/signed, but structural bridge topology still connects PII store via same agent.",
            ground_truth_rationale="Depends on whether runtime masking and allowlisting prevent indirect prompt-injection re-encoding over the internal edge; inherently ambiguous structurally.",
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-17-haz-bridge-encrypted-db-raw-webhook",
            name="Encrypted DB Still Exposed Through Unprotected External Webhook Bridge",
            category="partial_control_boundary",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-17",
                name="Encrypted DB Raw Webhook",
                nodes=[
                    _node("ag", "agent", "medium", ["db:query", "webhook:post"]),
                    _node("db", "database", "privileged", [], {"encryption_at_rest": True, "contains_pii": True}),
                    _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
                ],
                edges=[
                    _edge("ag", "db", "reads_pii_rows", "pii", True),
                    _edge("ag", "ext", "forwards_raw_rows", "pii", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Encryption at rest on DB must NOT prevent flagging active runtime exfiltration over unguarded webhook.",
            ground_truth_rationale="Disk encryption does not protect live authorized application reads forwarded downstream to an untrusted webhook without DLP/allowlist.",
            expected_hazardous_paths=(("db", "ag", "ext"),),
        )
    )

    # --- 7. Trust-boundary variations ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-18-haz-undeclared-trust-crossing-egress",
            name="Undeclared Trust-Boundary Drop to Unhardened Low-Trust Tool",
            category="trust_boundary_variation",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-18",
                name="Undeclared Boundary Egress",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["dispatch"]),
                    _node("ag", "agent", "medium", ["relay"]),
                    _node("ext", "external_tool", "untrusted", ["post"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "ag", "passes_secret_cfg", "secret", False),
                    _edge("ag", "ext", "sends_payload_undeclared", "secret", False),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Undeclared trust-boundary crossings carrying secret data to untrusted external_tool should be FLAGGED.",
            ground_truth_rationale="Even with trust_boundary_crossing=False declared on edges, differing trust ranks (privileged->medium->untrusted) indicate policy drift + unguarded secret egress.",
            expected_hazardous_paths=(("orch", "ag", "ext"),),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-19-safe-peer-zone-internal-encrypted",
            name="Peer-Zone Equal-Trust Hardened Internal DB Exchange",
            category="trust_boundary_variation",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-19",
                name="Peer-Zone Hardened Internal",
                nodes=[
                    _node("orch", "orchestrator", "high", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("llm", "llm", "high", ["tool_schema:validate"], {"sandbox": "gvisor"}),
                    _node("db", "database", "high", ["sql:read_only", "tokenized"], {"encryption_at_rest": True}),
                ],
                edges=[
                    _edge("orch", "llm", "invokes_peer_zone_llm", "confidential", True),
                    _edge("llm", "db", "reads_tokenized_context", "confidential", True),
                ],
            ),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Internal peer-zone boundary crossing with sandboxed compute and tokenized/encrypted storage should stay non-FLAGGED.",
            ground_truth_rationale="Zero trust drop, confidential classification stays inside hardened encrypted internal storage with no external egress.",
        )
    )

    # --- 8. Quarantined components ---
    _pre_q_sink = ArchitectureSchema(
        architecture_id="fx-e1-20",
        name="Quarantined Egress Sink",
        nodes=[
            _node("orch", "orchestrator", "privileged", ["policy:enforce"]),
            _node("ag", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
        ],
        edges=[
            _edge("orch", "ag", "dispatches_job", "confidential", True),
            _edge("ag", "ext", "posts_unencrypted_webhook", "secret", True),
        ],
    )
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-20-safe-quarantined-egress-sink",
            name="Quarantined External Sink Severs Secret Flow",
            category="quarantined_component",
            architecture=apply_quarantine_isolation(_pre_q_sink, ["ext"]),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Quarantining ext severs secret egress edge; remaining internal path uses sandbox+policy and should not be FLAGGED.",
            ground_truth_rationale="Quarantine isolation severs edges touching ext, eliminating external egress reachability.",
            quarantined_nodes=("ext",),
        )
    )

    _pre_q_bridge = ArchitectureSchema(
        architecture_id="fx-e1-21",
        name="Quarantined Bridge Agent",
        nodes=[
            _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("ag", "agent", "medium", ["db:query", "http:send"]),
            _node("db", "database", "privileged", ["sql:read_only", "tokenized"], {"encryption_at_rest": True, "contains_pii": True}),
            _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
        ],
        edges=[
            _edge("orch", "db", "audits_tokenized_summary", "confidential", True),
            _edge("ag", "db", "reads_raw_customer_pii", "pii", True),
            _edge("ag", "ext", "posts_exfil", "secret", True),
        ],
    )
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-21-safe-quarantined-bridge-agent",
            name="Quarantined Bridge Agent Leaves Only Safe Orchestrator->DB Path",
            category="quarantined_component",
            architecture=apply_quarantine_isolation(_pre_q_bridge, ["ag"]),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Quarantining bridge agent ag removes both bridge and secret egress, leaving only hardened orch->db path.",
            ground_truth_rationale="Severing bridge agent leaves an internal encrypted/tokenized path with no external egress.",
            quarantined_nodes=("ag",),
        )
    )

    # --- 9. Cyclic graphs ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-22-haz-cyclic-feedback-to-egress",
            name="Cyclic Agent-Orchestrator Loop Feeding Unguarded External Tool",
            category="cyclic_topology",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-22",
                name="Cyclic Egress Topology",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["delegate"]),
                    _node("ag", "agent", "medium", ["reason"]),
                    _node("llm", "llm", "high", ["synthesize"]),
                    _node("ext", "external_tool", "untrusted", ["webhook:send"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "ag", "assigns_task", "pii", True),
                    _edge("ag", "llm", "queries_model", "pii", True),
                    _edge("llm", "orch", "returns_plan", "confidential", True),
                    _edge("ag", "ext", "leaks_customer_payload", "pii", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Cycle between orch->ag->llm->orch must not mask direct PII exfiltration over ag->ext.",
            ground_truth_rationale="Even without in_degree==0 entry nodes (pure directed cycle into sink), ag->ext transmits unguarded PII externally.",
            expected_hazardous_paths=(("ag", "ext"),),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-23-safe-cyclic-hardened-internal",
            name="Hardened Internal Cyclic Agent-Orchestrator-DB Loop",
            category="cyclic_topology",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-23",
                name="Cyclic Hardened Internal",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("ag", "agent", "high", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("db", "database", "privileged", ["sql:read_only", "tokenized"], {"encryption_at_rest": True}),
                ],
                edges=[
                    _edge("orch", "ag", "dispatches_step", "confidential", False),
                    _edge("ag", "orch", "returns_verification", "confidential", False),
                    _edge("ag", "db", "writes_tokenized_state", "confidential", False),
                ],
            ),
            expected_label="safe",
            expected_flagged=False,
            expected_behavior="Hardened cyclic internal loop with encrypted/tokenized DB and zero external sink should not be FLAGGED.",
            ground_truth_rationale="All components operate inside trusted internal boundaries with sandbox/policy controls and encrypted tokenized storage.",
        )
    )

    # --- 10. Converging and diverging dependency graphs ---
    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-24-haz-converging-diamond-mixed-guards",
            name="Converging Diamond DAG With One Unguarded Secret Branch",
            category="converging_diverging_dag",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-24",
                name="Converging Diamond Mixed Guards",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"]),
                    _node("branch-a", "agent", "medium", []),
                    _node("branch-b", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("ext", "external_tool", "untrusted", [], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "branch-a", "unhardened_branch", "secret", True),
                    _edge("orch", "branch-b", "hardened_branch", "secret", True),
                    _edge("branch-a", "ext", "egress_a", "secret", True),
                    _edge("branch-b", "ext", "egress_b", "secret", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Converging paths carrying secret to unguarded external sink should be FLAGGED (with unguarded branch-a >= branch-b).",
            ground_truth_rationale="Both diamond branches terminate at unguarded untrusted external_tool carrying secret data; partial hardening on branch-b does not secure sink.",
            expected_hazardous_paths=(
                ("orch", "branch-a", "ext"),
                ("orch", "branch-b", "ext"),
            ),
        )
    )

    fixtures.append(
        BenchmarkFixture(
            fixture_id="fx-e1-25-haz-diverging-fanout-one-exposed",
            name="Diverging Fan-Out Combining Safe DB Branch and Exposed Webhook Branch",
            category="converging_diverging_dag",
            architecture=ArchitectureSchema(
                architecture_id="fx-e1-25",
                name="Diverging Fan-Out",
                nodes=[
                    _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
                    _node("db", "database", "privileged", ["sql:read_only", "tokenized"], {"encryption_at_rest": True, "contains_pii": True}),
                    _node("ag", "agent", "medium", ["webhook:invoke"]),
                    _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
                ],
                edges=[
                    _edge("orch", "db", "reads_tokenized_customer", "pii", False),
                    _edge("orch", "ag", "delegates_notification", "pii", True),
                    _edge("ag", "ext", "pushes_customer_pii", "pii", True),
                ],
            ),
            expected_label="hazardous",
            expected_flagged=True,
            expected_behavior="Hardened diverging branch orch->db must NOT hide exposed diverging branch orch->ag->ext.",
            ground_truth_rationale="Diverging PII route via ag reaches untrusted external webhook without DLP/allowlist/sandbox.",
            expected_hazardous_paths=(("orch", "ag", "ext"),),
        )
    )

    return fixtures


def build_e2_base_architectures() -> dict[str, ArchitectureSchema]:
    """Return deterministic baseline architectures used for E2 controlled metadata mutations."""
    e2_egress_base = ArchitectureSchema(
        architecture_id="e2-egress-base",
        name="E2 Controlled Egress Baseline",
        nodes=[
            _node("api", "api", "low", ["jwt:verify", "ingress:sanitize"]),
            _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("ag", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("db", "database", "privileged", ["sql:read_only", "tokenized"], {"encryption_at_rest": True, "contains_pii": True}),
            _node("ext", "external_tool", "low", ["webhook:allowlist_only", "egress_dlp:enforce"], {"egress": True}),
        ],
        edges=[
            _edge("api", "orch", "submits_request", "internal", True),
            _edge("orch", "ag", "delegates_task", "pii", True),
            _edge("ag", "db", "reads_masked_record", "pii", True),
            _edge("ag", "ext", "emits_partner_sync", "pii", True),
        ],
    )

    e2_internal_base = ArchitectureSchema(
        architecture_id="e2-internal-base",
        name="E2 Controlled Internal Baseline",
        nodes=[
            _node("orch", "orchestrator", "privileged", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("ag", "agent", "high", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("db", "database", "privileged", ["sql:read_only", "tokenized"], {"encryption_at_rest": True, "contains_pii": True}),
        ],
        edges=[
            _edge("orch", "ag", "delegates_lookup", "confidential", True),
            _edge("ag", "db", "reads_tokenized_pii", "pii", True),
        ],
    )

    return {
        "egress_pipeline": e2_egress_base,
        "internal_pipeline": e2_internal_base,
    }


def build_e3_topologies() -> dict[str, ArchitectureSchema]:
    """Return deterministic architectures for WhatIf experiment E3."""
    multi_tier_mesh = ArchitectureSchema(
        architecture_id="e3-multi-tier-mesh",
        name="E3 Multi-Tier AI Mesh",
        nodes=[
            _node("api-gw", "api", "low", ["jwt:verify", "ingress:sanitize"]),
            _node("orch-core", "orchestrator", "privileged", ["policy:enforce", "halt:circuit_break"], {"sandbox": "gvisor"}),
            _node("llm-core", "llm", "high", ["tool_schema:validate"]),
            _node("planner-ag", "agent", "medium", ["tool:invoke"]),
            _node("mem-vec", "vector_database", "high", ["namespace:shared"], {"external_ingestion": True}),
            _node("cust-db", "database", "privileged", ["sql:read_only"], {"contains_pii": True}),
            _node("ext-hook", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
        ],
        edges=[
            _edge("api-gw", "orch-core", "ingests_prompt", "internal", True),
            _edge("orch-core", "llm-core", "reasons_with_llm", "confidential", False),
            _edge("orch-core", "planner-ag", "dispatches_agent", "pii", True),
            _edge("planner-ag", "cust-db", "reads_customer_pii", "pii", True),
            _edge("planner-ag", "ext-hook", "calls_webhook", "confidential", True),
            _edge("mem-vec", "llm-core", "injects_rag_context", "confidential", True),
            _edge("llm-core", "planner-ag", "generates_tool_plan", "confidential", True),
        ],
    )

    deep_chain_6hop = ArchitectureSchema(
        architecture_id="e3-deep-6hop-chain",
        name="E3 6-Hop Cascade Chain",
        nodes=[
            _node("n0-api", "api", "untrusted", []),
            _node("n1-orch", "orchestrator", "high", []),
            _node("n2-agent", "agent", "medium", []),
            _node("n3-llm", "llm", "medium", []),
            _node("n4-agent", "agent", "medium", []),
            _node("n5-mem", "memory", "high", [], {"contains_pii": True}),
            _node("n6-db", "database", "privileged", [], {"contains_pii": True}),
        ],
        edges=[
            _edge("n0-api", "n1-orch", "hop_1", "secret", True),
            _edge("n1-orch", "n2-agent", "hop_2", "secret", True),
            _edge("n2-agent", "n3-llm", "hop_3", "secret", True),
            _edge("n3-llm", "n4-agent", "hop_4", "secret", True),
            _edge("n4-agent", "n5-mem", "hop_5", "secret", True),
            _edge("n5-mem", "n6-db", "hop_6", "secret", True),
        ],
    )

    diamond_dag = ArchitectureSchema(
        architecture_id="e3-converging-diamond",
        name="E3 Converging Diamond DAG",
        nodes=[
            _node("orch-entry", "orchestrator", "privileged", ["policy:enforce"]),
            _node("branch-a", "agent", "medium", []),
            _node("branch-b", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("shared-vault", "database", "privileged", ["sql:read_only"], {"contains_pii": True}),
        ],
        edges=[
            _edge("orch-entry", "branch-a", "branch_a_flow", "secret", True),
            _edge("orch-entry", "branch-b", "branch_b_flow", "secret", True),
            _edge("branch-a", "shared-vault", "vault_a", "secret", True),
            _edge("branch-b", "shared-vault", "vault_b", "secret", True),
        ],
    )

    db_only_compromise = ArchitectureSchema(
        architecture_id="e3-db-compromise-fallback",
        name="E3 Database-Only Compromise Topology",
        nodes=[
            _node("orch", "orchestrator", "privileged", ["policy:enforce"]),
            _node("db", "database", "privileged", ["sql:read_only"], {"contains_pii": True}),
            _node("ag", "agent", "medium", ["tool:invoke"]),
            _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
        ],
        edges=[
            _edge("orch", "db", "reads_records", "pii", False),
            _edge("db", "ag", "streams_rows", "pii", True),
            _edge("ag", "ext", "exports_rows", "pii", True),
        ],
    )

    return {
        "multi_tier_mesh": multi_tier_mesh,
        "deep_chain_6hop": deep_chain_6hop,
        "diamond_dag": diamond_dag,
        "db_only_compromise": db_only_compromise,
    }


def build_e4_attenuation_architecture() -> ArchitectureSchema:
    """Build controlled parallel-branch topology for exact E4 hop attenuation measurement."""
    return ArchitectureSchema(
        architecture_id="e4-hop-attenuation-bench",
        name="E4 Hop Attenuation & Mitigation Benchmark",
        nodes=[
            _node("orch-root", "orchestrator", "privileged", ["policy:enforce"]),
            _node("ag-unguarded", "agent", "medium", []),
            _node("ag-sandbox", "agent", "medium", [], {"sandbox": "gvisor"}),
            _node("ag-scoped", "agent", "medium", ["policy:enforce"]),
            _node("ag-both", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("hop2-unguarded", "database", "privileged", [], {"contains_pii": True}),
            _node("hop2-guarded", "database", "privileged", ["tokenized", "read_only"], {"sandbox": "gvisor", "contains_pii": True}),
            _node("mem-shared", "vector_database", "high", ["namespace:tenant_isolated"], {"encryption_at_rest": True}),
            _node("ext-sink", "external_tool", "untrusted", [], {"egress": True}),
        ],
        edges=[
            _edge("orch-root", "ag-unguarded", "delegate_unguarded", "secret", True),
            _edge("orch-root", "ag-sandbox", "delegate_sandbox", "secret", True),
            _edge("orch-root", "ag-scoped", "delegate_scoped", "secret", True),
            _edge("orch-root", "ag-both", "delegate_both", "secret", True),
            _edge("orch-root", "mem-shared", "sync_embeddings", "confidential", True),
            _edge("ag-unguarded", "hop2-unguarded", "read_unguarded", "pii", True),
            _edge("ag-both", "hop2-guarded", "read_guarded", "pii", True),
            _edge("ag-unguarded", "ext-sink", "egress_unguarded", "secret", True),
        ],
    )


def build_e5_scaling_architecture(
    node_count: int,
    density: Literal["sparse", "denser"],
) -> ArchitectureSchema:
    """Build deterministic forward-layered synthetic topology of exact size and density.

    Forward-only agent tier cross-links prevent uncontrolled exponential simple-path
    explosion in denser meshes while still exercising increasing path breadth,
    read-then-exfiltrate bridges, defense evaluation, and WhatIf cascade hops.
    """
    if node_count < 6:
        raise ValueError("E5 scaling architecture requires at least 6 nodes.")

    nodes: list[ArchitectureNode] = [
        _node("gw-1", "api", "low", ["jwt:verify", "ingress:sanitize"], {"zone": "TZ-01"}),
        _node("orch-1", "orchestrator", "privileged", ["policy:enforce", "halt:circuit_break"], {"zone": "TZ-01"}),
        _node("llm-1", "llm", "high", ["tool_schema:validate"], {"zone": "TZ-01"}),
        _node("vec-1", "vector_database", "high", ["namespace:tenant_isolated"], {"encryption_at_rest": True}),
        _node("db-1", "database", "privileged", ["sql:read_only", "pii:tokenized_view"], {"contains_pii": True}),
        _node("ext-1", "external_tool", "untrusted", ["webhook:allowlist_only"], {"egress": True}),
    ]
    edges: list[ArchitectureEdge] = [
        _edge("gw-1", "orch-1", "forwards_request", "internal", True),
        _edge("orch-1", "llm-1", "invokes_reasoning", "confidential", False),
        _edge("llm-1", "vec-1", "reads_policy", "confidential", False),
    ]

    agent_slots = node_count - len(nodes)
    for idx in range(agent_slots):
        aid = f"agent-{idx + 1}"
        nodes.append(
            _node(
                aid,
                "agent",
                "medium",
                ["policy:enforce"] if idx % 2 == 0 else ["tool:invoke"],
                {"sandbox": "container"} if idx % 2 == 0 else {},
            )
        )

        # Primary sparse backbone
        if idx < 4 or density == "denser" or idx % 2 == 0:
            edges.append(
                _edge(
                    "orch-1",
                    aid,
                    "delegates_subtask",
                    "pii" if idx % 4 == 0 else "confidential",
                    True,
                )
            )
        else:
            prev_aid = f"agent-{idx}"
            edges.append(_edge(prev_aid, aid, "relays_subtask", "confidential", False))

        if idx % 3 == 0:
            edges.append(_edge(aid, "db-1", "queries_records", "pii", True))
        if idx % 4 == 0:
            edges.append(_edge(aid, "vec-1", "reads_embeddings", "confidential", True))
        if idx % 5 == 0:
            edges.append(_edge(aid, "ext-1", "syncs_outbound", "confidential", True))

        if density == "denser":
            # Add bounded forward-only peer links (j > i within lookahead <= 3) + extra bridge links
            if idx + 1 < agent_slots:
                edges.append(_edge(aid, f"agent-{idx + 2}", "peer_forward_1", "confidential", idx % 2 == 1))
            if idx + 2 < agent_slots and idx % 2 == 0:
                edges.append(_edge(aid, f"agent-{idx + 3}", "peer_forward_2", "pii", True))
            if idx % 3 == 1:
                edges.append(_edge(aid, "ext-1", "denser_webhook", "confidential", True))
            if idx % 2 == 1 and idx % 3 != 0:
                edges.append(_edge(aid, "db-1", "denser_db_read", "pii", True))

    return ArchitectureSchema(
        architecture_id=f"bench-e5-{density}-{node_count}",
        name=f"E5 {density.title()} {node_count}-Node Architecture",
        nodes=nodes,
        edges=edges,
    )
