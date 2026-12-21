"""Verity Swarm & Self-Healing MCP Server.

Kontrak sama pilar lain: streamable-http + stdio (+sse), bind 127.0.0.1,
port default 8070 (``VERITY_SWARM_MCP_PORT``), auth header/stdio
authenticator bersama, 401 sebelum initialize, tanpa fallback, tanpa
kredensial menolak start, ProductionGuard, threadpool, versi tunggal.

Tool membungkus domain apa adanya: katalog 14 agen (validasi akses/DAG/
envelope/QA gate), antrean HITL, recovery ledger, schema-drift canary,
what-if simulator, benchmark k-anonymity, deteksi domain hilang, dan
metadata ingest lampiran (base64, berkas mentah tidak disimpan).
State HITL/recovery/canary persisten tenant-scoped di store berkas
(namespace ``swarm``) sehingga tahan restart dan terisolasi per tenant.
Batas jujur: katalog agen adalah registri allowlist, bukan 14 agen yang
berjalan otonom; swarm tidak membaca data pilar persisten.
"""
import asyncio
import os
from datetime import datetime
from decimal import Decimal

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.overlay_common import (
    dec, item_list, opt_str, req_bool, req_int, req_str, serialize,
)
from verity.mcp_server.p0_common import (
    FilePillarStore, HardeningConfig, ProductionGuard, VERITY_VERSION,
    decode_upload_base64, resolve_tenant, run_pillar_server,
)
from verity_swarm.domain.orchestrator import (
    AGENT_PORTFOLIO_V2, SwarmOrchestrator, VerityAgentEnvelope,
)
from verity_swarm.platform.self_healing import (
    ClosedLoopRecoveryLedger, DeterministicWhatIfSimulator, RecoveryState,
    RecoveryTicket, SchemaDriftCanaryEngine, WhatIfBaseline,
    ZeroFrictionIngestionEngine, ZeroPiiBenchmarkEngine,
)


class SwarmService:
    namespace = "swarm"

    def __init__(self, authenticator, store=None, environ=None):
        self.auth = authenticator
        self.store = store or FilePillarStore(self.namespace, (), environ=environ)

    # --- state persisten tenant -------------------------------------------------
    def _load(self, tenant_id: str):
        state = self.store.get_state(tenant_id)
        orch = SwarmOrchestrator()
        orch._hitl_queue = {
            k: {**v, "estimated_impact_idr": Decimal(v["estimated_impact_idr"])}
            for k, v in state.get("hitl_queue", {}).items()}
        orch._audit_log = list(state.get("audit_log", []))
        ledger = ClosedLoopRecoveryLedger()
        for ref, t in state.get("recovery_tickets", {}).items():
            ledger._tickets[ref] = RecoveryTicket(
                ticket_id=t["ticket_id"], tenant_id=t["tenant_id"],
                claim_reference_no=t["claim_reference_no"],
                claimed_amount=Decimal(t["claimed_amount"]),
                recovered_amount=Decimal(t["recovered_amount"]),
                state=RecoveryState(t["state"]), fencing_token=t["fencing_token"],
                bank_mutation_ref=t.get("bank_mutation_ref"),
                created_at=datetime.fromisoformat(t["created_at"]),
                reconciled_at=(datetime.fromisoformat(t["reconciled_at"])
                               if t.get("reconciled_at") else None))
        canary_state = state.get("canary", {})
        canary = SchemaDriftCanaryEngine(
            {k: set(v) for k, v in canary_state.get("mappings", {}).items()})
        canary._version = int(canary_state.get("version", 1))
        canary._quarantine_queue = list(canary_state.get("quarantine", []))
        return state, orch, ledger, canary

    def _save(self, tenant_id, state, orch, ledger, canary) -> None:
        state["hitl_queue"] = serialize(orch._hitl_queue)
        state["audit_log"] = serialize(orch._audit_log)
        state["recovery_tickets"] = serialize(ledger._tickets)
        state["canary"] = {
            "mappings": {k: sorted(v) for k, v in canary._rule_packs.items()},
            "version": canary._version,
            "quarantine": canary._quarantine_queue,
        }
        self.store.save_state(tenant_id, state)

    # --- katalog & validasi (stateless) -----------------------------------------
    def list_swarm_agents(self, tenant_id: str) -> dict:
        return {"agent_count": len(AGENT_PORTFOLIO_V2),
                "unique_tools": len({t for a in AGENT_PORTFOLIO_V2
                                     for t in a.allowed_tools}),
                "agents": serialize(list(AGENT_PORTFOLIO_V2)),
                "note": "Registri allowlist deterministik, bukan agen otonom berjalan."}

    def validate_agent_tool_access(self, tenant_id, agent_name, tool_name) -> dict:
        ok = SwarmOrchestrator().validate_tool_access(
            req_str(agent_name, "agent_name", 100), req_str(tool_name, "tool_name", 100))
        return {"agent_name": agent_name, "tool_name": tool_name, "authorized": ok}

    def validate_swarm_dag(self, tenant_id, edges) -> dict:
        pairs = []
        for e in item_list(edges, "edges"):
            pairs.append((req_str(e.get("from_agent"), "from_agent", 100),
                          req_str(e.get("to_agent"), "to_agent", 100)))
        return {"topological_order": SwarmOrchestrator().validate_dag(pairs)}

    def create_agent_envelope(self, tenant_id, sender_agent, recipient_agent,
                              action_requested, payload=None,
                              requires_hitl_approval=False) -> dict:
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("ERR_VALIDATION_FAILED: payload harus object.")
        env = VerityAgentEnvelope.create(
            tenant_id, req_str(sender_agent, "sender_agent", 100),
            req_str(recipient_agent, "recipient_agent", 100),
            req_str(action_requested, "action_requested", 200), payload or {},
            requires_hitl_approval=req_bool(requires_hitl_approval,
                                            "requires_hitl_approval"))
        return serialize(env)

    def qa_critic_gate(self, tenant_id, narrative, locked_metrics) -> dict:
        if not isinstance(locked_metrics, dict) or len(locked_metrics) > 100:
            raise ValueError("ERR_VALIDATION_FAILED: locked_metrics harus object maks 100 entri.")
        metrics = {req_str(k, "metric_name", 100): dec(v, k)
                   for k, v in locked_metrics.items()}
        state, orch, ledger, canary = self._load(tenant_id)
        ok, reason = orch.qa_critic_gate(
            opt_str(narrative, "narrative", 8000), metrics)
        self._save(tenant_id, state, orch, ledger, canary)
        return {"verified": ok, "reason": reason}

    # --- HITL persisten -----------------------------------------------------------
    def enqueue_hitl_action(self, tenant_id, idempotency_key, agent_name,
                            action_type, estimated_impact_idr) -> dict:
        state, orch, ledger, canary = self._load(tenant_id)
        entry = orch.enqueue_hitl_action(
            tenant_id, req_str(idempotency_key, "idempotency_key", 128),
            req_str(agent_name, "agent_name", 100),
            req_str(action_type, "action_type", 200),
            dec(estimated_impact_idr, "estimated_impact_idr"))
        self._save(tenant_id, state, orch, ledger, canary)
        return serialize(entry)

    def approve_hitl_action(self, tenant_id, idempotency_key, fencing_token,
                            approver) -> dict:
        state, orch, ledger, canary = self._load(tenant_id)
        entry = orch.approve_and_dispatch_hitl(
            tenant_id, req_str(idempotency_key, "idempotency_key", 128),
            req_str(fencing_token, "fencing_token", 128),
            req_str(approver, "approver", 200))
        self._save(tenant_id, state, orch, ledger, canary)
        return serialize(entry)

    # --- recovery ledger persisten ------------------------------------------------
    def register_recovery_ticket(self, tenant_id, claim_reference_no,
                                 claimed_amount_idr) -> dict:
        state, orch, ledger, canary = self._load(tenant_id)
        ref = req_str(claim_reference_no, "claim_reference_no", 128)
        existing = ledger._tickets.get(ref)
        if existing is not None and existing.tenant_id == tenant_id:
            return {**serialize(existing), "idempotent_replay": True}
        ticket = ledger.register_ticket(
            tenant_id, ref, dec(claimed_amount_idr, "claimed_amount_idr"))
        self._save(tenant_id, state, orch, ledger, canary)
        return serialize(ticket)

    def transition_recovery_ticket(self, tenant_id, claim_reference_no, new_state,
                                   fencing_token, recovered_amount_idr=None,
                                   bank_mutation_ref=None) -> dict:
        state, orch, ledger, canary = self._load(tenant_id)
        ref = req_str(claim_reference_no, "claim_reference_no", 128)
        ticket = ledger._tickets.get(ref)
        if ticket is None or ticket.tenant_id != tenant_id:
            raise ValueError("ERR_NOT_FOUND: tiket recovery tidak ditemukan untuk tenant ini.")
        try:
            target = RecoveryState(req_str(new_state, "new_state", 40))
        except ValueError as exc:
            raise ValueError(
                f"ERR_VALIDATION_FAILED: new_state harus salah satu "
                f"{[s.value for s in RecoveryState]}.") from exc
        updated = ledger.transition(
            ref, target, req_str(fencing_token, "fencing_token", 128),
            recovered_amount=(dec(recovered_amount_idr, "recovered_amount_idr")
                              if recovered_amount_idr is not None else None),
            bank_mutation_ref=(req_str(bank_mutation_ref, "bank_mutation_ref", 128)
                               if bank_mutation_ref else None))
        self._save(tenant_id, state, orch, ledger, canary)
        return serialize(updated)

    def recovery_telemetry(self, tenant_id) -> dict:
        _, _, ledger, _ = self._load(tenant_id)
        return serialize(ledger.compute_telemetry(tenant_id))

    # --- canary persisten ---------------------------------------------------------
    def validate_schema_headers(self, tenant_id, source_channel, headers, job_id) -> dict:
        if not isinstance(headers, list) or len(headers) > 500 or \
                not all(isinstance(h, str) for h in headers):
            raise ValueError("ERR_VALIDATION_FAILED: headers harus list string maks 500.")
        state, orch, ledger, canary = self._load(tenant_id)
        alert = canary.validate_headers(
            req_str(source_channel, "source_channel", 64), headers,
            req_str(job_id, "job_id", 128))
        self._save(tenant_id, state, orch, ledger, canary)
        return {"rule_pack_version": canary.rule_pack_version,
                "alert": serialize(alert) if alert else None,
                "status": "QUARANTINED" if alert else "OK"}

    def hot_reload_rule_pack(self, tenant_id, source_channel, additional_headers) -> dict:
        if not isinstance(additional_headers, list) or len(additional_headers) > 500 or \
                not all(isinstance(h, str) for h in additional_headers):
            raise ValueError("ERR_VALIDATION_FAILED: additional_headers harus list string maks 500.")
        state, orch, ledger, canary = self._load(tenant_id)
        replayed = canary.hot_reload_rule_pack(
            req_str(source_channel, "source_channel", 64), set(additional_headers))
        self._save(tenant_id, state, orch, ledger, canary)
        return {"rule_pack_version": canary.rule_pack_version,
                "replayed_job_ids": replayed}

    # --- kalkulasi stateless --------------------------------------------------------
    def _baseline(self, baseline) -> WhatIfBaseline:
        if not isinstance(baseline, dict):
            raise ValueError("ERR_VALIDATION_FAILED: baseline harus object.")
        return WhatIfBaseline(
            monthly_gmv=dec(baseline.get("monthly_gmv"), "monthly_gmv"),
            cogs_pct=dec(baseline.get("cogs_pct"), "cogs_pct"),
            admin_fee_pct=dec(baseline.get("admin_fee_pct"), "admin_fee_pct"),
            voucher_pct=dec(baseline.get("voucher_pct"), "voucher_pct"),
            fixed_ad_spend=dec(baseline.get("fixed_ad_spend"), "fixed_ad_spend"),
            fixed_ops_cost=dec(baseline.get("fixed_ops_cost"), "fixed_ops_cost"),
            handling_pct=dec(baseline.get("handling_pct", "0"), "handling_pct"))

    def simulate_what_if(self, tenant_id, baseline, delta_admin_fee_pct,
                         delta_voucher_pct) -> dict:
        result = DeterministicWhatIfSimulator().simulate_scenario_a(
            self._baseline(baseline), dec(delta_admin_fee_pct, "delta_admin_fee_pct"),
            dec(delta_voucher_pct, "delta_voucher_pct"))
        return serialize(result)

    def simulate_breakeven(self, tenant_id, baseline, new_admin_fee_pct,
                           new_voucher_pct, target_net_profit_idr,
                           avg_handling_pct="2.20") -> dict:
        result = DeterministicWhatIfSimulator().simulate_scenario_b_breakeven(
            self._baseline(baseline), dec(new_admin_fee_pct, "new_admin_fee_pct"),
            dec(new_voucher_pct, "new_voucher_pct"),
            dec(target_net_profit_idr, "target_net_profit_idr"),
            dec(avg_handling_pct, "avg_handling_pct"))
        return serialize(result)

    def compile_benchmark_percentiles(self, tenant_id, category_code, metric_name,
                                      tenant_ratios) -> dict:
        if not isinstance(tenant_ratios, dict) or len(tenant_ratios) > 10000:
            raise ValueError("ERR_VALIDATION_FAILED: tenant_ratios harus object maks 10000 entri.")
        ratios = {req_str(k, "tenant_alias", 100): dec(v, k)
                  for k, v in tenant_ratios.items()}
        result = ZeroPiiBenchmarkEngine().compile_percentiles(
            req_str(category_code, "category_code", 64),
            req_str(metric_name, "metric_name", 100), ratios)
        return serialize(result)

    def detect_missing_domains(self, tenant_id, submitted_domains,
                               required_domains) -> dict:
        for name, value in (("submitted_domains", submitted_domains),
                            ("required_domains", required_domains)):
            if not isinstance(value, list) or len(value) > 100 or \
                    not all(isinstance(v, str) for v in value):
                raise ValueError(f"ERR_VALIDATION_FAILED: {name} harus list string maks 100.")
        missing = ZeroFrictionIngestionEngine().detect_missing_domains(
            set(submitted_domains), set(required_domains))
        return {"missing_domains": missing,
                "status": "COMPLETE" if not missing else "PARTIAL"}

    def ingest_attachment_metadata(self, tenant_id, domain_folder, filename,
                                   file_content_base64, dkim_valid, spf_valid) -> dict:
        raw = decode_upload_base64(file_content_base64, filename)
        result = ZeroFrictionIngestionEngine().ingest_email_attachment(
            tenant_id, req_str(domain_folder, "domain_folder", 64),
            req_bool(dkim_valid, "dkim_valid"), req_bool(spf_valid, "spf_valid"), raw)
        return serialize(result)


def build_default_service(environ=None) -> SwarmService:
    env = os.environ if environ is None else environ
    return SwarmService(ApiKeyAuthenticator.from_env(environ=env), environ=env)


_TOOLS = [
    ("list_swarm_agents", lambda s, t, a: s.list_swarm_agents(t)),
    ("validate_agent_tool_access", lambda s, t, a: s.validate_agent_tool_access(
        t, a["agent_name"], a["tool_name"])),
    ("validate_swarm_dag", lambda s, t, a: s.validate_swarm_dag(t, a["edges"])),
    ("create_agent_envelope", lambda s, t, a: s.create_agent_envelope(
        t, a["sender_agent"], a["recipient_agent"], a["action_requested"],
        a.get("payload"), a.get("requires_hitl_approval", False))),
    ("qa_critic_gate", lambda s, t, a: s.qa_critic_gate(
        t, a["narrative"], a["locked_metrics"])),
    ("enqueue_hitl_action", lambda s, t, a: s.enqueue_hitl_action(
        t, a["idempotency_key"], a["agent_name"], a["action_type"],
        a["estimated_impact_idr"])),
    ("approve_hitl_action", lambda s, t, a: s.approve_hitl_action(
        t, a["idempotency_key"], a["fencing_token"], a["approver"])),
    ("register_recovery_ticket", lambda s, t, a: s.register_recovery_ticket(
        t, a["claim_reference_no"], a["claimed_amount_idr"])),
    ("transition_recovery_ticket", lambda s, t, a: s.transition_recovery_ticket(
        t, a["claim_reference_no"], a["new_state"], a["fencing_token"],
        a.get("recovered_amount_idr"), a.get("bank_mutation_ref"))),
    ("recovery_telemetry", lambda s, t, a: s.recovery_telemetry(t)),
    ("validate_schema_headers", lambda s, t, a: s.validate_schema_headers(
        t, a["source_channel"], a["headers"], a["job_id"])),
    ("hot_reload_rule_pack", lambda s, t, a: s.hot_reload_rule_pack(
        t, a["source_channel"], a["additional_headers"])),
    ("simulate_what_if", lambda s, t, a: s.simulate_what_if(
        t, a["baseline"], a["delta_admin_fee_pct"], a["delta_voucher_pct"])),
    ("simulate_breakeven", lambda s, t, a: s.simulate_breakeven(
        t, a["baseline"], a["new_admin_fee_pct"], a["new_voucher_pct"],
        a["target_net_profit_idr"], a.get("avg_handling_pct", "2.20"))),
    ("compile_benchmark_percentiles", lambda s, t, a: s.compile_benchmark_percentiles(
        t, a["category_code"], a["metric_name"], a["tenant_ratios"])),
    ("detect_missing_domains", lambda s, t, a: s.detect_missing_domains(
        t, a["submitted_domains"], a["required_domains"])),
    ("ingest_attachment_metadata", lambda s, t, a: s.ingest_attachment_metadata(
        t, a["domain_folder"], a["filename"], a["file_content_base64"],
        a["dkim_valid"], a["spf_valid"])),
]


def create_server(service: SwarmService, host: str = "127.0.0.1",
                  port: int = 8070, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc
    guard = guard or ProductionGuard("swarm", HardeningConfig.from_env())
    mcp = FastMCP("verity-swarm-mcp", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    def _register(name, fn, doc):
        async def handler(ctx: Context, arguments: dict | None = None) -> dict:
            tenant_id = await resolve_tenant(service.auth, ctx)
            async def _call():
                return await asyncio.to_thread(fn, service, tenant_id, arguments or {})
            return await guard.run_tool(tenant_id, name, _call)
        handler.__name__ = name
        handler.__doc__ = doc
        mcp.tool(name=name)(handler)

    docs = {
        "list_swarm_agents": "Katalog 14 agen registri allowlist (bukan agen otonom) + jumlah tool unik.",
        "validate_agent_tool_access": "Validasi least-privilege: agen boleh memanggil tool ini?",
        "validate_swarm_dag": "Validasi DAG antar agen bebas siklus; edges [{from_agent,to_agent}].",
        "create_agent_envelope": "Buat envelope verity.agent.v1; payload berisi kunci rahasia ditolak.",
        "qa_critic_gate": "EvidenceGuard: naskah hanya boleh memuat angka Rp dari locked_metrics.",
        "enqueue_hitl_action": "Antrekan aksi HITL persisten tenant-scoped (idempotent per idempotency_key).",
        "approve_hitl_action": "Setujui+dispatch aksi HITL dengan fencing_token yang benar.",
        "register_recovery_ticket": "Daftarkan tiket recovery klaim persisten (idempotent per claim_reference_no tenant).",
        "transition_recovery_ticket": "Transisi state tiket recovery sesuai state machine + fencing_token.",
        "recovery_telemetry": "Telemetri recovery tenant: total klaim, pulih, recovery rate %.",
        "validate_schema_headers": "Canary schema drift: header tak dikenal dikarantina persisten.",
        "hot_reload_rule_pack": "Tambah header dikenal ke rule pack dan replay karantina yang kini valid.",
        "simulate_what_if": "Simulasi what-if deterministik Decimal: delta fee admin/voucher.",
        "simulate_breakeven": "Simulasi GMV break-even untuk target laba bersih.",
        "compile_benchmark_percentiles": "Persentil benchmark zero-PII; wajib >=10 tenant (k-anonymity).",
        "detect_missing_domains": "Domain data yang belum terkirim dari yang wajib.",
        "ingest_attachment_metadata": "Metadata lampiran base64 (hash+baris) sesudah DKIM/SPF; berkas mentah tidak disimpan.",
    }
    for name, fn in _TOOLS:
        _register(name, fn, docs[name])
    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Swarm & Self-Healing MCP Server",
        env_prefix="VERITY_SWARM_MCP", default_port=8070,
        build_service=build_default_service, create_server=create_server,
        argv=argv, pillar="swarm")


if __name__ == "__main__":
    main()
