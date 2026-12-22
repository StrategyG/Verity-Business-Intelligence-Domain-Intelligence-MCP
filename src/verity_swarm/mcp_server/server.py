"""Verity Swarm & Self-Healing MCP Server.

Kontrak sama pilar lain: streamable-http + stdio (+sse), bind 127.0.0.1,
port default 8070 (``VERITY_SWARM_MCP_PORT``), auth header/stdio
authenticator bersama, 401 sebelum initialize, tanpa fallback, tanpa
kredensial menolak start, ProductionGuard, threadpool, versi tunggal.

Tool membungkus domain apa adanya: katalog 14 agen (validasi akses/DAG/
envelope/QA gate), antrean HITL, recovery ledger, schema-drift canary,
what-if simulator, benchmark k-anonymity, deteksi domain hilang, dan
metadata ingest lampiran (base64, berkas mentah tidak disimpan).
State HITL/recovery/canary persisten tenant-scoped (store berkas namespace
``swarm``, atau PostgreSQL RLS migrasi 0010+0011 bila ``DATABASE_URL``
terisi) sehingga tahan restart dan terisolasi per tenant; baca-ubah-tulis
state terserialisasi antar-proses (advisory lock PostgreSQL / flock berkas)
dan disinkronkan ke tabel domain HITL/recovery/schema-drift. ``detect_missing_domains``
dapat menurunkan domain terkirim dari audit persisten pilar tenant.
Batas jujur: katalog agen adalah registri allowlist, bukan 14 agen yang
berjalan otonom; benchmark tetap menerima rasio dari pemanggil karena
agregasi lintas-tenant dari data nyata tidak didukung domain (k-anonymity
membutuhkan sampel banyak tenant yang tidak boleh dibaca server ini).
"""
import asyncio
import os
from datetime import datetime
from decimal import Decimal

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.overlay_common import (
    dec, item_list, opt_str, overlay_store, req_bool, req_int, req_str,
    serialize,
)
from verity.mcp_server.p0_common import (
    FilePillarStore, HardeningConfig, ProductionGuard, VERITY_VERSION,
    decode_upload_base64, resolve_principal, resolve_tenant, run_pillar_server,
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
        self._environ = environ
        self.store = store or overlay_store(self.namespace, environ=environ)

    # --- state persisten tenant -------------------------------------------------
    def _load(self, tenant_id: str, state: dict | None = None):
        if state is None:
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

    @staticmethod
    def _dump(state, orch, ledger, canary) -> None:
        state["hitl_queue"] = serialize(orch._hitl_queue)
        state["audit_log"] = serialize(orch._audit_log)
        state["recovery_tickets"] = serialize(ledger._tickets)
        state["canary"] = {
            "mappings": {k: sorted(v) for k, v in canary._rule_packs.items()},
            "version": canary._version,
            "quarantine": canary._quarantine_queue,
        }

    def _transact(self, tenant_id, fn):
        """Baca-ubah-tulis state dalam satu transaksi store terkunci.

        PostgreSQL: advisory lock per (namespace, tenant) dalam transaksi
        yang sama. Berkas: flock per tenant. Dua penulis bersamaan tidak
        kehilangan update; kegagalan fn membatalkan tulisan.
        """
        holder = {}

        def _mut(state):
            _, orch, ledger, canary = self._load(tenant_id, state)
            holder["result"] = fn(orch, ledger, canary)
            self._dump(state, orch, ledger, canary)

        self.store.update_state(tenant_id, _mut)
        return holder["result"]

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
        ok, reason = self._transact(
            tenant_id, lambda orch, ledger, canary: orch.qa_critic_gate(
                opt_str(narrative, "narrative", 8000), metrics))
        return {"verified": ok, "reason": reason}

    # --- HITL persisten -----------------------------------------------------------
    def enqueue_hitl_action(self, tenant_id, idempotency_key, agent_name,
                            action_type, estimated_impact_idr) -> dict:
        entry = self._transact(
            tenant_id, lambda orch, ledger, canary: orch.enqueue_hitl_action(
                tenant_id, req_str(idempotency_key, "idempotency_key", 128),
                req_str(agent_name, "agent_name", 100),
                req_str(action_type, "action_type", 200),
                dec(estimated_impact_idr, "estimated_impact_idr")))
        return serialize(entry)

    def approve_hitl_action(self, tenant_id, idempotency_key, fencing_token,
                            principal=None, decision="APPROVED") -> dict:
        # Identitas approver hanya dari principal terautentikasi; tidak
        # ada argumen approver bebas di schema tool.
        entry = self._transact(
            tenant_id,
            lambda orch, ledger, canary: orch.approve_and_dispatch_hitl(
                tenant_id, req_str(idempotency_key, "idempotency_key", 128),
                req_str(fencing_token, "fencing_token", 128),
                principal=principal,
                decision=req_str(decision, "decision", 16)))
        return serialize(entry)

    # --- recovery ledger persisten ------------------------------------------------
    def register_recovery_ticket(self, tenant_id, claim_reference_no,
                                 claimed_amount_idr) -> dict:
        ref = req_str(claim_reference_no, "claim_reference_no", 128)
        amount = dec(claimed_amount_idr, "claimed_amount_idr")

        def _fn(orch, ledger, canary):
            existing = ledger._tickets.get(ref)
            if existing is not None and existing.tenant_id == tenant_id:
                return {**serialize(existing), "idempotent_replay": True}
            return serialize(ledger.register_ticket(tenant_id, ref, amount))

        return self._transact(tenant_id, _fn)

    def transition_recovery_ticket(self, tenant_id, claim_reference_no, new_state,
                                   fencing_token, recovered_amount_idr=None,
                                   bank_mutation_ref=None) -> dict:
        ref = req_str(claim_reference_no, "claim_reference_no", 128)
        try:
            target = RecoveryState(req_str(new_state, "new_state", 40))
        except ValueError as exc:
            raise ValueError(
                f"ERR_VALIDATION_FAILED: new_state harus salah satu "
                f"{[s.value for s in RecoveryState]}.") from exc
        token = req_str(fencing_token, "fencing_token", 128)
        recovered = (dec(recovered_amount_idr, "recovered_amount_idr")
                     if recovered_amount_idr is not None else None)
        bank_ref = (req_str(bank_mutation_ref, "bank_mutation_ref", 128)
                    if bank_mutation_ref else None)

        def _fn(orch, ledger, canary):
            ticket = ledger._tickets.get(ref)
            if ticket is None or ticket.tenant_id != tenant_id:
                raise ValueError(
                    "ERR_NOT_FOUND: tiket recovery tidak ditemukan untuk "
                    "tenant ini.")
            return serialize(ledger.transition(
                ref, target, token, recovered_amount=recovered,
                bank_mutation_ref=bank_ref))

        return self._transact(tenant_id, _fn)

    def recovery_telemetry(self, tenant_id) -> dict:
        _, _, ledger, _ = self._load(tenant_id)
        return serialize(ledger.compute_telemetry(tenant_id))

    # --- canary persisten ---------------------------------------------------------
    def validate_schema_headers(self, tenant_id, source_channel, headers, job_id) -> dict:
        if not isinstance(headers, list) or len(headers) > 500 or \
                not all(isinstance(h, str) for h in headers):
            raise ValueError("ERR_VALIDATION_FAILED: headers harus list string maks 500.")
        channel = req_str(source_channel, "source_channel", 64)
        job = req_str(job_id, "job_id", 128)

        def _fn(orch, ledger, canary):
            alert = canary.validate_headers(channel, headers, job)
            return {"rule_pack_version": canary.rule_pack_version,
                    "alert": serialize(alert) if alert else None,
                    "status": "QUARANTINED" if alert else "OK"}

        return self._transact(tenant_id, _fn)

    def hot_reload_rule_pack(self, tenant_id, source_channel, additional_headers) -> dict:
        if not isinstance(additional_headers, list) or len(additional_headers) > 500 or \
                not all(isinstance(h, str) for h in additional_headers):
            raise ValueError("ERR_VALIDATION_FAILED: additional_headers harus list string maks 500.")
        channel = req_str(source_channel, "source_channel", 64)
        extra = set(additional_headers)

        def _fn(orch, ledger, canary):
            replayed = canary.hot_reload_rule_pack(channel, extra)
            return {"rule_pack_version": canary.rule_pack_version,
                    "replayed_job_ids": replayed}

        return self._transact(tenant_id, _fn)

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
        if hasattr(self.store, "save_benchmark"):
            self.store.save_benchmark(tenant_id, serialize(result))
        return serialize(result)

    def _persistent_domains(self, tenant_id) -> dict:
        """Domain yang terbukti punya audit persisten untuk tenant ini."""
        from verity_gateway.domain.pillar_reader import PillarRunReader

        env = os.environ if self._environ is None else self._environ
        found = {}
        reader = PillarRunReader(environ=env)
        for pillar, run in reader.read_all(tenant_id).items():
            if run is not None:
                found[pillar] = run["source"]
        for namespace in ("compliance", "lead_risk", "marketing"):
            store = overlay_store(namespace, environ=env)
            latest = None
            if hasattr(store, "latest_run"):
                try:
                    latest = store.latest_run(tenant_id)
                except Exception:
                    latest = None
            else:
                # Store berkas: ada berkas run tenant = domain terkirim.
                import hashlib
                from pathlib import Path

                root = Path(env.get("VERITY_DATA_DIR") or ".verity_data")
                runs_dir = (root / namespace
                            / hashlib.sha256(str(tenant_id).encode()).hexdigest()
                            / "runs")
                if runs_dir.is_dir() and any(runs_dir.glob("*.json")):
                    latest = {"report_id": "file-store"}
            if latest is not None:
                found[namespace] = "laporan overlay persisten tenant"
        return found

    def detect_missing_domains(self, tenant_id, submitted_domains=None,
                               required_domains=None,
                               use_persistent_pillars=False) -> dict:
        required = required_domains or [
            "marketplace", "finance", "inventory",
            "compliance", "lead_risk", "marketing"]
        for name, value in (("submitted_domains", submitted_domains or []),
                            ("required_domains", required)):
            if not isinstance(value, list) or len(value) > 100 or \
                    not all(isinstance(v, str) for v in value):
                raise ValueError(f"ERR_VALIDATION_FAILED: {name} harus list string maks 100.")
        submitted = {str(v).strip().lower() for v in (submitted_domains or [])}
        persistent = {}
        if use_persistent_pillars or not submitted:
            persistent = self._persistent_domains(tenant_id)
            submitted |= set(persistent)
        required_set = {str(v).strip().lower() for v in required}
        missing = ZeroFrictionIngestionEngine().detect_missing_domains(
            submitted, required_set)
        return {"missing_domains": missing,
                "submitted_domains": sorted(submitted & required_set),
                "persistent_domain_sources": persistent,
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


def create_server(service: SwarmService, host: str = "127.0.0.1",
                  port: int = 8070, guard=None):
    """Server FastMCP dengan schema per-field untuk ke-17 tool swarm.

    Setiap tool punya parameter bertipe eksplisit (bukan ``arguments``
    generik); validasi domain di service tetap berlaku di atasnya.
    """
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc
    guard = guard or ProductionGuard("swarm", HardeningConfig.from_env())
    mcp = FastMCP("verity-swarm-mcp", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    async def _run(ctx, name, fn):
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, name, lambda: asyncio.to_thread(fn, tenant_id))

    async def _run_principal(ctx, name, fn):
        principal = await resolve_principal(service.auth, ctx)
        return await guard.run_tool(
            principal.tenant_id, name,
            lambda: asyncio.to_thread(fn, principal))

    @mcp.tool()
    async def list_swarm_agents(ctx: Context) -> dict:
        """Katalog 14 agen registri allowlist (bukan agen otonom) + jumlah tool unik."""
        return await _run(ctx, "list_swarm_agents", service.list_swarm_agents)

    @mcp.tool()
    async def validate_agent_tool_access(ctx: Context, agent_name: str,
                                         tool_name: str) -> dict:
        """Validasi least-privilege: agen boleh memanggil tool ini?"""
        return await _run(ctx, "validate_agent_tool_access", lambda t:
            service.validate_agent_tool_access(t, agent_name, tool_name))

    @mcp.tool()
    async def validate_swarm_dag(ctx: Context, edges: list[dict]) -> dict:
        """Validasi DAG antar agen bebas siklus; edges [{from_agent,to_agent}]."""
        return await _run(ctx, "validate_swarm_dag", lambda t:
            service.validate_swarm_dag(t, edges))

    @mcp.tool()
    async def create_agent_envelope(ctx: Context, sender_agent: str,
                                    recipient_agent: str,
                                    action_requested: str,
                                    payload: dict | None = None,
                                    requires_hitl_approval: bool = False) -> dict:
        """Buat envelope verity.agent.v1; payload berisi kunci rahasia ditolak."""
        return await _run(ctx, "create_agent_envelope", lambda t:
            service.create_agent_envelope(t, sender_agent, recipient_agent,
                                          action_requested, payload,
                                          requires_hitl_approval))

    @mcp.tool()
    async def qa_critic_gate(ctx: Context, narrative: str,
                             locked_metrics: dict) -> dict:
        """EvidenceGuard: naskah hanya boleh memuat angka Rp dari locked_metrics (nilai string desimal)."""
        return await _run(ctx, "qa_critic_gate", lambda t:
            service.qa_critic_gate(t, narrative, locked_metrics))

    @mcp.tool()
    async def enqueue_hitl_action(ctx: Context, idempotency_key: str,
                                  agent_name: str, action_type: str,
                                  estimated_impact_idr: str) -> dict:
        """Antrekan aksi HITL persisten tenant-scoped (idempotent per idempotency_key)."""
        return await _run(ctx, "enqueue_hitl_action", lambda t:
            service.enqueue_hitl_action(t, idempotency_key, agent_name,
                                        action_type, estimated_impact_idr))

    @mcp.tool()
    async def approve_hitl_action(ctx: Context, idempotency_key: str,
                                  fencing_token: str,
                                  decision: str = "APPROVED") -> dict:
        """Putuskan aksi HITL tepat sekali; identitas approver dari principal terautentikasi ber-role approver, bukan argumen."""
        return await _run_principal(ctx, "approve_hitl_action", lambda pr:
            service.approve_hitl_action(pr.tenant_id, idempotency_key,
                                        fencing_token, principal=pr,
                                        decision=decision))

    @mcp.tool()
    async def register_recovery_ticket(ctx: Context, claim_reference_no: str,
                                       claimed_amount_idr: str) -> dict:
        """Daftarkan tiket recovery klaim persisten (idempotent per claim_reference_no tenant)."""
        return await _run(ctx, "register_recovery_ticket", lambda t:
            service.register_recovery_ticket(t, claim_reference_no,
                                             claimed_amount_idr))

    @mcp.tool()
    async def transition_recovery_ticket(ctx: Context, claim_reference_no: str,
                                         new_state: str, fencing_token: str,
                                         recovered_amount_idr: str | None = None,
                                         bank_mutation_ref: str | None = None) -> dict:
        """Transisi state tiket recovery sesuai state machine + fencing_token."""
        return await _run(ctx, "transition_recovery_ticket", lambda t:
            service.transition_recovery_ticket(t, claim_reference_no, new_state,
                                               fencing_token,
                                               recovered_amount_idr,
                                               bank_mutation_ref))

    @mcp.tool()
    async def recovery_telemetry(ctx: Context) -> dict:
        """Telemetri recovery tenant: total klaim, pulih, recovery rate %."""
        return await _run(ctx, "recovery_telemetry", service.recovery_telemetry)

    @mcp.tool()
    async def validate_schema_headers(ctx: Context, source_channel: str,
                                      headers: list[str], job_id: str) -> dict:
        """Canary schema drift: header tak dikenal dikarantina persisten."""
        return await _run(ctx, "validate_schema_headers", lambda t:
            service.validate_schema_headers(t, source_channel, headers, job_id))

    @mcp.tool()
    async def hot_reload_rule_pack(ctx: Context, source_channel: str,
                                   additional_headers: list[str]) -> dict:
        """Tambah header dikenal ke rule pack dan replay karantina yang kini valid."""
        return await _run(ctx, "hot_reload_rule_pack", lambda t:
            service.hot_reload_rule_pack(t, source_channel, additional_headers))

    @mcp.tool()
    async def simulate_what_if(ctx: Context, baseline: dict,
                               delta_admin_fee_pct: str,
                               delta_voucher_pct: str) -> dict:
        """Simulasi what-if deterministik Decimal: baseline {monthly_gmv,cogs_pct,admin_fee_pct,voucher_pct,fixed_ad_spend,fixed_ops_cost[,handling_pct]} string desimal."""
        return await _run(ctx, "simulate_what_if", lambda t:
            service.simulate_what_if(t, baseline, delta_admin_fee_pct,
                                     delta_voucher_pct))

    @mcp.tool()
    async def simulate_breakeven(ctx: Context, baseline: dict,
                                 new_admin_fee_pct: str,
                                 new_voucher_pct: str,
                                 target_net_profit_idr: str,
                                 avg_handling_pct: str = "2.20") -> dict:
        """Simulasi GMV break-even untuk target laba bersih (string desimal)."""
        return await _run(ctx, "simulate_breakeven", lambda t:
            service.simulate_breakeven(t, baseline, new_admin_fee_pct,
                                       new_voucher_pct, target_net_profit_idr,
                                       avg_handling_pct))

    @mcp.tool()
    async def compile_benchmark_percentiles(ctx: Context, category_code: str,
                                            metric_name: str,
                                            tenant_ratios: dict) -> dict:
        """Persentil benchmark zero-PII dari rasio pemanggil; wajib >=10 tenant (k-anonymity), nilai string desimal."""
        return await _run(ctx, "compile_benchmark_percentiles", lambda t:
            service.compile_benchmark_percentiles(t, category_code, metric_name,
                                                  tenant_ratios))

    @mcp.tool()
    async def detect_missing_domains(ctx: Context,
                                     submitted_domains: list[str] | None = None,
                                     required_domains: list[str] | None = None,
                                     use_persistent_pillars: bool = False) -> dict:
        """Domain data yang belum terkirim; kosong/use_persistent_pillars menurunkan dari audit persisten pilar tenant."""
        return await _run(ctx, "detect_missing_domains", lambda t:
            service.detect_missing_domains(t, submitted_domains,
                                           required_domains,
                                           use_persistent_pillars))

    @mcp.tool()
    async def ingest_attachment_metadata(ctx: Context, domain_folder: str,
                                         filename: str,
                                         file_content_base64: str,
                                         dkim_valid: bool,
                                         spf_valid: bool) -> dict:
        """Metadata lampiran base64 (hash+baris) sesudah DKIM/SPF; berkas mentah tidak disimpan."""
        return await _run(ctx, "ingest_attachment_metadata", lambda t:
            service.ingest_attachment_metadata(t, domain_folder, filename,
                                               file_content_base64,
                                               dkim_valid, spf_valid))

    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Swarm & Self-Healing MCP Server",
        env_prefix="VERITY_SWARM_MCP", default_port=8070,
        build_service=build_default_service, create_server=create_server,
        argv=argv, pillar="swarm")


if __name__ == "__main__":
    main()
