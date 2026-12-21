"""Registri agen konseptual Dot-OS (LEGACY/pustaka, bukan katalog kanonis).

Fakta hitungan dari kode ini: 14 agen, 44 penugasan, 35 nama tool unik
ber-namespace konseptual (mis. ``mcp1.ingest_marketplace_report``).
Katalog kanonis yang dipakai server Swarm (8070) adalah
``verity_swarm.domain.orchestrator.AGENT_PORTFOLIO_V2``: 14 agen yang sama
namanya, 44 penugasan, 44 tool unik. Klaim zip "35 tool unik" benar untuk
file ini saja dan TIDAK menggantikan katalog swarm; nama-nama di sini
dipetakan ke server existing di ``get_dot_os_capability_map``.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class AgentDefinitionV2:
    agent_id: str
    cluster: str
    introduced_in: str
    required_mcps: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    is_advisory_only: bool


AGENT_REGISTRY_V2: dict[str, AgentDefinitionV2] = {
    # Kluster A — Orkestrasi (2 Agen)
    "Verity-CEO-Orchestrator": AgentDefinitionV2(
        "Verity-CEO-Orchestrator", "A_ORCHESTRATION", "v1.0", (),
        ("gateway.get_executive_business_pulse", "gateway.get_urgent_action_queue", "gateway.run_what_if_simulation"),
        False,
    ),
    "Verity-Workflow-Planner": AgentDefinitionV2(
        "Verity-Workflow-Planner", "A_ORCHESTRATION", "v1.0", (),
        ("engine5.check_usage_meter", "marketplace.check_bundle_entitlement", "ingestion.poll_zero_friction_drop"),
        False,
    ),
    # Kluster B — Swarm Marketplace & Growth (5 Agen)
    "Marketplace-Profit-Auditor": AgentDefinitionV2(
        "Marketplace-Profit-Auditor", "B_MARKETPLACE_GROWTH", "v1.0", ("MCP1_MARKETPLACE",),
        ("mcp1.ingest_marketplace_report", "mcp1.reconcile_settlement_and_fees", "mcp1.calculate_sku_profit_and_margin"),
        False,
    ),
    "Dispute-Claim-Recovery": AgentDefinitionV2(
        "Dispute-Claim-Recovery", "B_MARKETPLACE_GROWTH", "v1.0", ("MCP1_MARKETPLACE",),
        ("mcp1.generate_audit_leakage_report", "gateway.get_urgent_action_queue", "recovery.track_claim_to_bank"),
        False,
    ),
    "SKU-Margin-Pricing-Strategist": AgentDefinitionV2(
        "SKU-Margin-Pricing-Strategist", "B_MARKETPLACE_GROWTH", "v1.0", ("MCP1_MARKETPLACE", "MCP3_INVENTORY"),
        ("mcp1.calculate_sku_profit_and_margin", "mcp3.analyze_stock_health_and_claims", "gateway.run_what_if_simulation"),
        False,
    ),
    "Marketplace-Store-Health": AgentDefinitionV2(
        "Marketplace-Store-Health", "B_MARKETPLACE_GROWTH", "v1.0", ("MCP1_MARKETPLACE", "MCP4_COMPLIANCE"),
        ("mcp1.ingest_marketplace_report", "mcp4.run_compliance_audit", "mcp4.analyze_compliance_deadlines_and_risks"),
        True,
    ),
    "Ad-Spend-Forensic-Agent": AgentDefinitionV2(
        "Ad-Spend-Forensic-Agent", "B_MARKETPLACE_GROWTH", "v2.0", ("MCP6_MARKETING",),
        ("mcp6.ingest_ad_spend_and_affiliate", "mcp6.audit_ad_waste_and_true_margin", "mcp6.generate_marketing_audit_pack"),
        False,
    ),
    # Kluster C — Swarm Operasional, Risiko & Alokasi Modal (5 Agen)
    "Cashflow-Forensic-Agent": AgentDefinitionV2(
        "Cashflow-Forensic-Agent", "C_OPERATIONS_RISK", "v1.0", ("MCP2_FINANCE",),
        ("mcp2.ingest_finance_statement", "mcp2.reconcile_cash_and_invoices", "mcp2.analyze_cashflow_and_anomalies", "mcp2.generate_finance_audit_pack"),
        False,
    ),
    "Warehouse-RTO-Guardian": AgentDefinitionV2(
        "Warehouse-RTO-Guardian", "C_OPERATIONS_RISK", "v1.0", ("MCP3_INVENTORY",),
        ("mcp3.ingest_inventory_report", "mcp3.reconcile_inventory_and_returns", "mcp3.analyze_stock_health_and_claims", "mcp3.generate_inventory_audit_pack"),
        False,
    ),
    "Tax-Permit-Compliance-Agent": AgentDefinitionV2(
        "Tax-Permit-Compliance-Agent", "C_OPERATIONS_RISK", "v1.0", ("MCP4_COMPLIANCE",),
        ("mcp4.ingest_compliance_dataset", "mcp4.run_compliance_audit", "mcp4.generate_compliance_audit_pack"),
        True,
    ),
    "B2B-Credit-Underwriter-Agent": AgentDefinitionV2(
        "B2B-Credit-Underwriter-Agent", "C_OPERATIONS_RISK", "v1.0", ("MCP5_LEAD_RISK",),
        ("mcp5.ingest_b2b_prospect_package", "mcp5.evaluate_counterparty_risk_and_score", "mcp5.recommend_credit_limits_and_top", "mcp5.generate_underwriting_audit_pack"),
        True,
    ),
    "Blended-MER-Strategist": AgentDefinitionV2(
        "Blended-MER-Strategist", "C_OPERATIONS_RISK", "v2.0", ("MCP6_MARKETING", "MCP2_FINANCE", "MCP3_INVENTORY"),
        ("mcp6.recommend_budget_and_roas_guard", "mcp2.analyze_cashflow_and_anomalies", "mcp3.analyze_stock_health_and_claims"),
        False,
    ),
    # Kluster D — Governance, QA Critic & Closed-Loop HITL (2 Agen)
    "Verity-QA-Critic-Agent": AgentDefinitionV2(
        "Verity-QA-Critic-Agent", "D_GOVERNANCE_HITL", "v1.0", (),
        ("gateway.verify_and_format_voice_briefing", "benchmark.query_zero_pii_percentiles"),
        False,
    ),
    "HITL-Approval-Dispatcher": AgentDefinitionV2(
        "HITL-Approval-Dispatcher", "D_GOVERNANCE_HITL", "v1.0", (),
        ("core.append_audit_log", "swarm.enqueue_hitl_approval", "recovery.track_claim_to_bank"),
        False,
    ),
}


def registry_counts() -> dict:
    flat = [t for a in AGENT_REGISTRY_V2.values() for t in a.allowed_tools]
    return {"agents": len(AGENT_REGISTRY_V2), "assignments": len(flat),
            "unique_tools": len(set(flat)),
            "canonical_catalog": "verity_swarm AGENT_PORTFOLIO_V2: "
                                 "14 agen, 44 penugasan, 44 tool unik"}
