"""Structured Message Envelope verity.agent.v1, 14-Agent Registry (44 Unique Tools), DAG & HITL Dispatcher."""
from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

from verity_compliance.core.decimal_math import ZERO, to_decimal, verify_narrative_evidence

FORBIDDEN_SECRET_KEYS = frozenset(
    {"api_key", "secret", "password", "token", "authorization", "db_password", "private_key"}
)


class SwarmSecurityError(ValueError):
    """Raised on secret leakage, unauthorized tool call, cycle detection, or fencing mismatch."""


@dataclass(frozen=True)
class AgentSpec:
    agent_id: int
    name: str
    cluster: str  # "A: Orkestrasi", "B: Marketplace", "C: Operasional", "D: Governance"
    mcp_servers: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    read_only: bool = True


# Exact 14-Agent Portfolio from Verity BI Master Blueprint v2.0 (44 unique tools, 44 least-privilege assignments; klaim lama 35 tidak cocok hitungan katalog)
AGENT_PORTFOLIO_V2: tuple[AgentSpec, ...] = (
    AgentSpec(1, "Verity-CEO-Orchestrator", "A: Orkestrasi", ("Gateway", "ALL"), ("get_business_pulse", "get_urgent_action_queue", "run_deterministic_what_if")),
    AgentSpec(2, "Verity-Workflow-Planner", "A: Orkestrasi", ("Engine#5", "Ingestion"), ("check_usage_quota", "verify_bundle_entitlement", "poll_zero_friction_drop")),
    AgentSpec(3, "Marketplace-Profit-Auditor", "B: Marketplace", ("MCP#1",), ("reconcile_order_escrow", "detect_margin_leakage", "get_quarantined_skus")),
    AgentSpec(4, "Dispute-Claim-Recovery", "B: Marketplace", ("MCP#1", "Gateway", "Recovery"), ("generate_dispute_pack", "register_recovery_ticket", "track_claim_status"), read_only=False),
    AgentSpec(5, "SKU-Margin-Pricing-Strategist", "B: Marketplace", ("MCP#1", "MCP#3", "Gateway"), ("compute_true_sku_margin", "simulate_price_sensitivity", "get_dead_capital_risk")),
    AgentSpec(6, "Marketplace-Store-Health", "B: Marketplace", ("MCP#1", "MCP#4"), ("check_penalty_points", "audit_seller_tier_qualification", "get_moderation_alerts")),
    AgentSpec(7, "Ad-Spend-Forensic-Agent", "B: Marketplace", ("MCP#6",), ("audit_stockout_ad_burn", "detect_illusory_roas_trap", "audit_affiliate_voucher_stack")),
    AgentSpec(8, "Cashflow-Forensic-Agent", "C: Operasional", ("MCP#2",), ("parse_bank_statement", "audit_qris_mdr_fee", "detect_duplicate_supplier_inv", "get_aged_receivables")),
    AgentSpec(9, "Warehouse-RTO-Guardian", "C: Operasional", ("MCP#3",), ("track_rto_sla_compliance", "explode_bom_components", "audit_inventory_shrinkage", "get_hero_sku_stockout_risk")),
    AgentSpec(10, "Tax-Permit-Compliance-Agent", "C: Operasional", ("MCP#4",), ("scan_listing_overclaims", "validate_tax_withholding", "track_permit_expiration")),
    AgentSpec(11, "B2B-Credit-Underwriter-Agent", "C: Operasional", ("MCP#5",), ("calculate_deterministic_dscr", "detect_round_trip_turnover", "score_counterparty_risk", "recommend_top_and_limit")),
    AgentSpec(12, "Blended-MER-Strategist", "C: Operasional", ("MCP#6", "MCP#2", "MCP#3"), ("compute_blended_mer", "optimize_cross_channel_budget", "simulate_cash_ad_capacity")),
    AgentSpec(13, "Verity-QA-Critic-Agent", "D: Governance", ("Gateway", "Benchmarks"), ("verify_evidence_guard_v2", "query_zero_pii_benchmarks")),
    AgentSpec(14, "HITL-Approval-Dispatcher", "D: Governance", ("Gateway", "Recovery"), ("dispatch_hitl_action", "record_immutable_audit_log", "reconcile_recovery_ledger"), read_only=False),
)

AGENTS_BY_NAME: dict[str, AgentSpec] = {a.name: a for a in AGENT_PORTFOLIO_V2}


def _scan_for_secrets(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_SECRET_KEYS:
                raise SwarmSecurityError(f"Forbidden secret key '{k}' in verity.agent.v1 envelope.")
            _scan_for_secrets(v)
    elif isinstance(obj, list):
        for item in obj:
            _scan_for_secrets(item)


@dataclass(frozen=True)
class VerityAgentEnvelope:
    envelope_version: str
    message_id: str
    correlation_id: str
    tenant_id: str
    timestamp_utc: str
    sender_agent: str
    recipient_agent: str
    action_requested: str
    payload: dict[str, Any]
    fencing_token: str | None = None
    requires_hitl_approval: bool = False
    evidence_hash: str = ""

    @classmethod
    def create(
        cls,
        tenant_id: str,
        sender_agent: str,
        recipient_agent: str,
        action_requested: str,
        payload: dict[str, Any],
        correlation_id: str | None = None,
        fencing_token: str | None = None,
        requires_hitl_approval: bool = False,
        evidence_hash: str = "",
    ) -> "VerityAgentEnvelope":
        if sender_agent not in AGENTS_BY_NAME or recipient_agent not in AGENTS_BY_NAME:
            raise SwarmSecurityError("Unknown sender or recipient agent in verity.agent.v1 envelope.")
        if sender_agent == recipient_agent:
            raise SwarmSecurityError("Self-loop message routing is forbidden.")
        _scan_for_secrets(payload)
        return cls(
            envelope_version="verity.agent.v1",
            message_id=f"msg_{uuid.uuid4().hex[:16]}",
            correlation_id=correlation_id or f"corr_{uuid.uuid4().hex[:16]}",
            tenant_id=tenant_id,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            sender_agent=sender_agent,
            recipient_agent=recipient_agent,
            action_requested=action_requested,
            payload=payload,
            fencing_token=fencing_token,
            requires_hitl_approval=requires_hitl_approval,
            evidence_hash=evidence_hash,
        )


class SwarmOrchestrator:
    """Enforces least-privilege tool allowlists, cycle-free DAGs, and EvidenceGuardV2 circuit breaker."""

    def __init__(self) -> None:
        self._hitl_queue: dict[str, dict[str, Any]] = {}
        self._audit_log: list[dict[str, Any]] = []
        self._hitl_lock = threading.Lock()

    def validate_tool_access(self, agent_name: str, tool_name: str) -> bool:
        spec = AGENTS_BY_NAME.get(agent_name)
        if spec is None:
            raise SwarmSecurityError(f"Unknown agent: {agent_name}")
        if tool_name not in spec.allowed_tools:
            raise SwarmSecurityError(f"Agent '{agent_name}' is NOT authorized to call tool '{tool_name}'.")
        return True

    def validate_dag(self, edges: list[tuple[str, str]]) -> list[str]:
        """Topological sort verifying cycle-free Directed Acyclic Graph (DAG)."""
        nodes: set[str] = set()
        adj: dict[str, list[str]] = {}
        indegree: dict[str, int] = {}
        for src, dst in edges:
            if src not in AGENTS_BY_NAME or dst not in AGENTS_BY_NAME:
                raise SwarmSecurityError(f"Unknown agent in DAG edge: {src} -> {dst}")
            nodes.add(src)
            nodes.add(dst)
            adj.setdefault(src, []).append(dst)
            indegree.setdefault(src, 0)
            indegree[dst] = indegree.get(dst, 0) + 1

        queue = sorted([n for n in nodes if indegree.get(n, 0) == 0])
        order: list[str] = []
        while queue:
            curr = queue.pop(0)
            order.append(curr)
            for nxt in adj.get(curr, []):
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    queue.append(nxt)
                    queue.sort()

        if len(order) != len(nodes):
            raise SwarmSecurityError("Cycle detected in Multi-Agent Swarm DAG; execution aborted.")
        return order

    def qa_critic_gate(self, narrative: str, locked_metrics: dict[str, Decimal]) -> tuple[bool, str]:
        ok, reason = verify_narrative_evidence(narrative, locked_metrics)
        if not ok:
            self._audit_log.append({"event": "EVIDENCE_GUARD_CIRCUIT_BREAK", "reason": reason})
        return ok, reason

    def enqueue_hitl_action(
        self,
        tenant_id: str,
        idempotency_key: str,
        agent_name: str,
        action_type: str,
        estimated_impact_idr: Decimal,
    ) -> dict[str, Any]:
        scoped_key = f"{tenant_id}:{idempotency_key}"
        if scoped_key in self._hitl_queue:
            existing = dict(self._hitl_queue[scoped_key])
            existing["idempotent_replay"] = True
            return existing

        entry = {
            "tenant_id": tenant_id,
            "idempotency_key": idempotency_key,
            "fencing_token": str(uuid.uuid4()),
            "agent_name": agent_name,
            "action_type": action_type,
            "estimated_impact_idr": to_decimal(estimated_impact_idr),
            "status": "PENDING_APPROVAL",
            "idempotent_replay": False,
        }
        self._hitl_queue[scoped_key] = entry
        self._audit_log.append({"event": "HITL_ENQUEUED", "key": scoped_key, "fencing_token": entry["fencing_token"]})
        return dict(entry)

    def approve_and_dispatch_hitl(
        self,
        tenant_id: str,
        idempotency_key: str,
        fencing_token: str,
        principal=None,
        decision: str = "APPROVED",
    ) -> dict[str, Any]:
        """Putuskan HITL tepat sekali oleh principal terautentikasi ber-role approver.

        ``principal`` wajib objek identitas dari autentikasi (tenant_id,
        principal_id, roles); string bebas ditolak. Transisi hanya dari
        PENDING_APPROVAL, di bawah lock, sehingga reuse fencing token dan
        dua approval paralel hanya satu yang berhasil.
        """
        if decision not in ("APPROVED", "REJECTED"):
            raise SwarmSecurityError("ERR_VALIDATION_FAILED: decision harus APPROVED atau REJECTED.")
        principal_id = getattr(principal, "principal_id", None)
        principal_tenant = getattr(principal, "tenant_id", None)
        roles = getattr(principal, "roles", None)
        if not principal_id or not principal_tenant or roles is None:
            raise SwarmSecurityError(
                "ERR_PRINCIPAL_REQUIRED: approval mewajibkan principal terautentikasi.")
        if principal_tenant != tenant_id:
            raise SwarmSecurityError(
                "ERR_TENANT_MISMATCH: principal tenant lain tidak boleh memutuskan tiket ini.")
        if "approver" not in roles:
            raise SwarmSecurityError(
                "ERR_APPROVER_ROLE_REQUIRED: principal tanpa role approver ditolak.")
        scoped_key = f"{tenant_id}:{idempotency_key}"
        with self._hitl_lock:
            entry = self._hitl_queue.get(scoped_key)
            if entry is None or entry.get("tenant_id") != tenant_id:
                raise SwarmSecurityError("HITL ticket not found for tenant.")
            if entry.get("status") != "PENDING_APPROVAL":
                raise SwarmSecurityError(
                    "ERR_STALE_FENCING_TOKEN: tiket sudah diputuskan; token tidak bisa dipakai ulang.")
            if entry["fencing_token"] != fencing_token:
                raise SwarmSecurityError("ERR_STALE_FENCING_TOKEN: Fencing token mismatch.")
            now = datetime.now(timezone.utc).isoformat()
            entry["status"] = "DISPATCHED" if decision == "APPROVED" else "REJECTED"
            entry["approved_by"] = principal_id
            entry["decision"] = decision
            entry["decided_at"] = now
            self._audit_log.append({
                "event": "HITL_DISPATCHED" if decision == "APPROVED" else "HITL_REJECTED",
                "key": scoped_key, "tenant_id": tenant_id,
                "principal_id": principal_id, "decision": decision,
                "timestamp_utc": now})
            return dict(entry)

    @property
    def immutable_audit_log(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._audit_log)
