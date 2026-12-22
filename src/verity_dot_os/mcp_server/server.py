"""Verity Dot-OS + Reverse-MCP MCP Server (satu server baru, port 8080).

Kontrak sama pilar lain: FastMCP streamable-http + stdio (+sse), bind
127.0.0.1, port default 8080 (``VERITY_DOT_OS_MCP_PORT``), auth
header/stdio authenticator bersama, 401 sebelum initialize, tanpa
fallback, tanpa kredensial menolak start, ProductionGuard, threadpool,
versi tunggal ``verity.__version__``.

Hanya kemampuan BARU yang diekspos (9 tool): peta kemampuan, what-if
briefing dari baseline eksplisit pemanggil, trigger Reverse-MCP +
keputusan HITL ber-fencing-token sekali pakai + daftar alert persisten,
verifikasi tanda tangan HMAC, verifikasi trust B2B (hash saja), dan
registry sertifikasi 5 gerbang atestasi mandiri. Kemampuan duplikat
zip TIDAK diekspos ulang: pulse/queue -> Executive Gateway 8030,
marketing engine -> Marketing 8060, self-healing/benchmark/registri
agen/HITL swarm -> Swarm 8070 (lihat ``get_dot_os_capability_map``).

State trigger/HITL/trust/sertifikasi persisten tenant-scoped (store
berkas namespace ``dot_os``, atau PostgreSQL RLS bila ``DATABASE_URL``
terisi; baris ternormalisasi disinkronkan ke tabel migrasi 0012+0013
dalam transaksi yang sama) sehingga tahan restart dan terisolasi per
tenant; baca-ubah-tulis terserialisasi antar-proses.

Batas jujur:
- Reverse-MCP hanya menghasilkan trigger/alert persisten + tiket HITL.
  Pengiriman keluar email/WhatsApp/webhook TIDAK dilakukan; payload
  bertanda tangan HMAC (bila ``VERITY_REVERSE_MCP_WEBHOOK_SECRET``
  dikonfigurasi) diserahkan ke pemanggil untuk diteruskan sendiri.
- ``APP_ENV=production`` fail-closed: secret webhook wajib (>=16
  karakter) dan API key demo/dev dikenal ditolak.
- Sertifikasi registry adalah atestasi mandiri boolean pengirim, bukan
  audit independen atas modul partner.
- What-if memakai baseline yang diberikan pemanggil; server tidak
  mengarang pulse/snapshot bisnis tenant.
"""
import asyncio
import hashlib
import json
import os
from decimal import Decimal, InvalidOperation

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.overlay_common import (
    dec, opt_str, overlay_store, req_bool, req_int, req_str, serialize,
)
from verity.mcp_server.p0_common import (
    HardeningConfig, ProductionGuard, VERITY_VERSION, resolve_principal,
    resolve_tenant, run_pillar_server,
)
from verity_dot_os.agents.registry_v2 import registry_counts
from verity_dot_os.core.security import (
    EvidenceGuardV2, HallucinationError, assert_zero_secret_in_args,
    fmt_idr,
)
from verity_dot_os.platform.b2b_trust_and_registry import (
    DotToDotB2BTrustLayer, FiveGateCertificationInput,
    VerityVerifiedMCPRegistry,
)
from verity_dot_os.platform.reverse_mcp import (
    ReverseMCPTriggerEngine, ReverseMCPTriggerRule,
)
from verity_dot_os.platform.what_if_simulator import (
    ProfitBaseline, run_what_if_simulation,
)

def _dec_precise(value, field: str) -> Decimal:
    """String desimal presisi penuh untuk rasio (overlay dec() membulatkan
    2 tempat: 0.036 -> 0.04, mengubah hasil what-if). Float ditolak."""
    if isinstance(value, (float, bool)) or value is None:
        raise ValueError(
            f"ERR_VALIDATION_FAILED: {field} harus string desimal, bukan float.")
    try:
        out = Decimal(str(value).strip())
    except InvalidOperation as exc:
        raise ValueError(
            f"ERR_VALIDATION_FAILED: {field} bukan string desimal valid.") from exc
    if not out.is_finite():
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus berhingga.")
    return out


_DEMO_KEYS = frozenset({
    "demo_local_key", "dev_local_key", "demo", "dev", "test_key",
    "verity_demo_key", "verity_dev_demo_key_change_in_prod",
})

CAPABILITY_MAP = {
    "server": "verity-dot-os-mcp",
    "port_default": 8080,
    "new_tools": [
        "get_dot_os_capability_map", "run_dot_what_if_briefing",
        "evaluate_reverse_mcp_trigger", "approve_reverse_mcp_hitl",
        "list_reverse_mcp_alerts",
        "verify_reverse_mcp_webhook_signature",
        "verify_b2b_counterparty_trust",
        "evaluate_mcp_registry_certification",
        "list_mcp_registry_certifications",
    ],
    "duplicate_capabilities_mapped_to_existing": [
        {"zip_capability": "dot gateway get_executive_business_pulse / "
                           "get_urgent_action_queue",
         "existing": "Executive Gateway MCP 8030 (audit persisten pilar)",
         "status": "legacy library only, not re-exposed"},
        {"zip_capability": "mcp6 marketing_engine",
         "existing": "Marketing MCP 8060 (audit_marketing_profit/"
                     "get_marketing_report/render_marketing_briefing)",
         "status": "legacy library only, not re-exposed"},
        {"zip_capability": "platform self_healing (recovery ledger, "
                           "schema-drift canary, benchmark, ingest)",
         "existing": "Swarm MCP 8070 (17 tool, state persisten)",
         "status": "legacy library only, not re-exposed"},
        {"zip_capability": "agents registry_v2 (35 tool konseptual unik, "
                           "44 penugasan)",
         "existing": "Swarm katalog kanonis AGENT_PORTFOLIO_V2 "
                     "(44 tool unik, 44 penugasan)",
         "status": "legacy library only, not re-exposed"},
        {"zip_capability": "api remote_mcp handler JSON-RPC manual",
         "existing": "FastMCP server ini (jalur utama)",
         "status": "legacy documented, auth before initialize"},
    ],
    "outbound_delivery": "NOT_PERFORMED: trigger/alert persisten saja; "
                         "email/WhatsApp/webhook tidak dikirim server",
    "certification_basis": "SELF_ATTESTED_GATES_NOT_INDEPENDENT_AUDIT",
}


class DotOSService:
    namespace = "dot_os"

    def __init__(self, authenticator, store=None, environ=None):
        self.auth = authenticator
        self._environ = environ
        env = os.environ if environ is None else environ
        self._webhook_secret = env.get("VERITY_REVERSE_MCP_WEBHOOK_SECRET") or None
        if self._webhook_secret is not None and len(self._webhook_secret) < 16:
            raise ValueError(
                "ERR_WEAK_WEBHOOK_SECRET: VERITY_REVERSE_MCP_WEBHOOK_SECRET "
                "minimal 16 karakter.")
        try:
            self._max_alerts = int(
                env.get("VERITY_DOT_OS_MAX_ALERTS_PER_TENANT") or 20)
        except ValueError as exc:
            raise ValueError(
                "ERR_CONFIG: VERITY_DOT_OS_MAX_ALERTS_PER_TENANT harus "
                "bilangan bulat >= 1.") from exc
        if self._max_alerts < 1:
            raise ValueError(
                "ERR_CONFIG: VERITY_DOT_OS_MAX_ALERTS_PER_TENANT harus >= 1.")
        self.store = store or overlay_store(self.namespace, environ=environ)

    # --- state persisten tenant ------------------------------------------------
    def _engine(self, state: dict) -> ReverseMCPTriggerEngine:
        engine = ReverseMCPTriggerEngine(
            webhook_secret=self._webhook_secret,
            max_alerts_per_tenant=self._max_alerts)
        engine.import_state(state.get("reverse_mcp") or {})
        return engine

    def _transact(self, tenant_id, fn):
        holder = {}

        def _mut(state):
            engine = self._engine(state)
            holder["result"] = fn(state, engine)
            state["reverse_mcp"] = engine.export_state()

        self.store.update_state(tenant_id, _mut)
        return holder["result"]

    # --- peta kemampuan ---------------------------------------------------------
    def get_capability_map(self, tenant_id: str) -> dict:
        return {**CAPABILITY_MAP, "registry_v2_legacy_counts": registry_counts(),
                "webhook_signing_configured": bool(self._webhook_secret)}

    # --- what-if briefing ---------------------------------------------------------
    def run_what_if_briefing(self, tenant_id, baseline, delta_admin_fee_rate,
                             delta_voucher_rate, draft_voice_script=None,
                             business_name=None) -> dict:
        if not isinstance(baseline, dict):
            raise ValueError("ERR_VALIDATION_FAILED: baseline harus object.")
        assert_zero_secret_in_args(baseline)
        base = ProfitBaseline(
            gmv_idr=dec(baseline.get("gmv_idr"), "gmv_idr"),
            hpp_rate=_dec_precise(baseline.get("hpp_rate"), "hpp_rate"),
            admin_fee_rate=_dec_precise(baseline.get("admin_fee_rate"), "admin_fee_rate"),
            shipping_rate=_dec_precise(baseline.get("shipping_rate"), "shipping_rate"),
            return_rate=_dec_precise(baseline.get("return_rate"), "return_rate"),
            fixed_ad_spend_idr=dec(baseline.get("fixed_ad_spend_idr"),
                                   "fixed_ad_spend_idr"))
        if base.gmv_idr <= 0:
            raise ValueError("ERR_VALIDATION_FAILED: gmv_idr harus > 0.")
        for field in ("hpp_rate", "admin_fee_rate", "shipping_rate",
                      "return_rate"):
            if not (Decimal("0") <= getattr(base, field) < Decimal("1")):
                raise ValueError(
                    f"ERR_VALIDATION_FAILED: {field} harus rasio 0 <= x < 1.")
        sim = run_what_if_simulation(
            baseline=base,
            delta_admin_fee_rate=_dec_precise(delta_admin_fee_rate,
                                     "delta_admin_fee_rate"),
            delta_voucher_rate=_dec_precise(delta_voucher_rate, "delta_voucher_rate"))
        locked = {
            "baseline_net_profit_idr": sim["baseline"]["net_profit_idr"],
            "projected_net_profit_idr":
                sim["scenario_a_same_volume"]["projected_net_profit_idr"],
            "profit_delta_pct":
                sim["scenario_a_same_volume"]["profit_delta_pct"],
            "required_gmv_idr":
                sim["scenario_b_break_even_profit"]["required_gmv_idr"],
            "required_volume_lift_pct":
                sim["scenario_b_break_even_profit"]["required_volume_lift_pct"],
        }
        name = opt_str(business_name, "business_name", 200) or "Bisnis Anda"
        EvidenceGuardV2.assert_zero_pii(name)
        viable = sim["scenario_b_break_even_profit"]["is_viable"]
        fallback = (
            f"Briefing {name}. Laba bersih baseline "
            f"{fmt_idr(Decimal(locked['baseline_net_profit_idr']))} menjadi "
            f"{fmt_idr(Decimal(locked['projected_net_profit_idr']))} "
            f"({locked['profit_delta_pct']}%).")
        if viable:
            fallback += (
                f" Untuk mempertahankan laba baseline, dibutuhkan omzet "
                f"{fmt_idr(Decimal(locked['required_gmv_idr']))} "
                f"(+{locked['required_volume_lift_pct']}%).")
        else:
            fallback += " Skenario break-even tidak viable pada rasio baru."
        draft = opt_str(draft_voice_script, "draft_voice_script", 8000)
        used_fallback = False
        safe_script = fallback
        if draft:
            EvidenceGuardV2.assert_zero_pii(draft)
            try:
                EvidenceGuardV2.verify_numbers(
                    draft, {k: v for k, v in locked.items() if v is not None})
                safe_script = draft
            except HallucinationError:
                used_fallback = True
        return {"simulation": sim, "executive_metrics_locked": locked,
                "voice_briefing_60s": safe_script,
                "used_fallback": used_fallback,
                "baseline_source": "CALLER_SUPPLIED_NOT_TENANT_SNAPSHOT"}

    # --- Reverse-MCP --------------------------------------------------------------
    def evaluate_trigger(self, tenant_id, trigger_code, domain_source,
                         entity_ref, impact_idr, proposed_action,
                         min_impact_idr="0", max_sla_days=None,
                         sla_days_left=None, cooldown_seconds=3600,
                         draft_message=None, idempotency_key=None,
                         extra_metadata=None) -> dict:
        if extra_metadata is not None:
            if not isinstance(extra_metadata, dict):
                raise ValueError(
                    "ERR_VALIDATION_FAILED: extra_metadata harus object.")
            assert_zero_secret_in_args(extra_metadata)
        rule = ReverseMCPTriggerRule(
            tenant_id=tenant_id,
            trigger_code=req_str(trigger_code, "trigger_code", 48),
            domain_source=req_str(domain_source, "domain_source", 32),
            min_impact_idr=dec(min_impact_idr, "min_impact_idr"),
            max_sla_days=(req_int(max_sla_days, "max_sla_days", 0, 3650)
                          if max_sla_days is not None else None),
            cooldown_seconds=req_int(cooldown_seconds, "cooldown_seconds",
                                     60, 86400 * 30))
        entity = req_str(entity_ref, "entity_ref", 128)
        action = req_str(proposed_action, "proposed_action", 500)
        EvidenceGuardV2.assert_zero_pii(entity)
        EvidenceGuardV2.assert_zero_pii(action)
        impact = dec(impact_idr, "impact_idr")
        if impact < 0:
            raise ValueError("ERR_VALIDATION_FAILED: impact_idr harus >= 0.")
        sla = (req_int(sla_days_left, "sla_days_left", -3650, 3650)
               if sla_days_left is not None else None)
        draft = opt_str(draft_message, "draft_message", 4000) or None
        idem = (req_str(idempotency_key, "idempotency_key", 128)
                if idempotency_key else None)

        def _fn(state, engine):
            if idem:
                seen = (state.get("idempotency") or {}).get(idem)
                if seen is not None:
                    return {**seen, "idempotent_replay": True}
            result = engine.evaluate_and_dispatch(
                rule=rule, entity_ref=entity, impact_idr=impact,
                proposed_action=action, sla_days_left=sla,
                draft_message=draft, extra_metadata=extra_metadata)
            rules = state.setdefault("trigger_rules", {})
            rules[rule.trigger_code] = {
                "trigger_code": rule.trigger_code,
                "domain_source": rule.domain_source.upper(),
                "min_impact_idr": str(rule.min_impact_idr),
                "max_sla_days": rule.max_sla_days,
                "cooldown_seconds": rule.cooldown_seconds,
                "is_active": True,
            }
            out = {
                "dispatched": result.dispatched,
                "reason": result.reason,
                "canonical_incident_key": result.canonical_incident_key,
                "fencing_token": (str(result.fencing_token)
                                  if result.fencing_token else None),
                "hitl_status": result.hitl_status,
                "payload": serialize(result.payload),
                "signature_headers": result.headers,
                "signing_status": ("SIGNED_HMAC_SHA256" if result.headers
                                   else "NOT_CONFIGURED"),
                "used_fallback": result.used_fallback,
                "delivery_status": "NOT_SENT_PERSISTENT_ONLY",
                "idempotent_replay": False,
            }
            if idem:
                state.setdefault("idempotency", {})[idem] = out
            return out

        return self._transact(tenant_id, _fn)

    def approve_hitl(self, tenant_id, canonical_incident_key, fencing_token,
                     principal=None, decision="APPROVED") -> dict:
        key = req_str(canonical_incident_key, "canonical_incident_key", 64)
        token_raw = req_str(fencing_token, "fencing_token", 32)
        try:
            token = int(token_raw)
        except ValueError as exc:
            raise ValueError(
                "ERR_VALIDATION_FAILED: fencing_token harus string "
                "bilangan bulat.") from exc

        def _fn(state, engine):
            ticket = engine._hitl_tickets.get(key)
            if ticket is None or ticket.get("tenant_id") != tenant_id:
                raise ValueError(
                    "ERR_NOT_FOUND: tiket HITL tidak ditemukan untuk "
                    "tenant ini.")
            decided = engine.approve_with_fencing_token(
                key, token, principal=principal,
                decision=req_str(decision, "decision", 16))
            return {
                "canonical_incident_key": key,
                "hitl_status": decided["status"],
                "approved_by": decided.get("approved_by"),
                "trigger_code": decided.get("trigger_code"),
                "impact_idr": decided.get("impact_idr"),
                "delivery_status": "NOT_SENT_PERSISTENT_ONLY",
            }

        return self._transact(tenant_id, _fn)

    def list_alerts(self, tenant_id, status=None, limit=50) -> dict:
        limit = req_int(limit, "limit", 1, 500)
        wanted = (req_str(status, "status", 24).upper() if status else None)
        state = self.store.get_state(tenant_id)
        tickets = (state.get("reverse_mcp") or {}).get("hitl_tickets") or {}
        alerts = []
        for key, t in tickets.items():
            if t.get("tenant_id") != tenant_id:
                continue
            if wanted and t.get("status") != wanted:
                continue
            alerts.append({
                "canonical_incident_key": key,
                "trigger_code": t.get("trigger_code"),
                "domain_source": t.get("domain_source"),
                "entity_ref": t.get("entity_ref"),
                "impact_idr": t.get("impact_idr"),
                "hitl_status": t.get("status"),
                "proposed_action": t.get("proposed_action"),
                "message": t.get("message"),
                "dispatched_at_epoch": t.get("dispatched_at_epoch"),
            })
        alerts.sort(key=lambda a: a.get("dispatched_at_epoch") or 0,
                    reverse=True)
        return {"alerts": alerts[:limit], "count": min(len(alerts), limit),
                "total": len(alerts),
                "delivery_status": "NOT_SENT_PERSISTENT_ONLY"}

    def verify_signature(self, tenant_id, payload_json, timestamp,
                         signature, nonce=None) -> dict:
        # Payload TIDAK di-strip: tanda tangan atas byte persis.
        if not isinstance(payload_json, str) or not payload_json \
                or len(payload_json) > 100000:
            raise ValueError(
                "ERR_VALIDATION_FAILED: payload_json wajib string "
                "tidak kosong maks 100000 karakter.")
        payload = payload_json
        ts = req_str(timestamp, "timestamp", 32)
        sig = req_str(signature, "signature", 200)
        nonce_value = req_str(nonce, "nonce", 128)
        # Konsumsi nonce di dalam transaksi state tenant terkunci:
        # replay bersamaan tepat satu yang lolos, tahan restart.
        def _fn(state, engine):
            ok = engine.verify_webhook_signature(
                payload.encode("utf-8"),
                {"X-Verity-Timestamp": ts, "X-Verity-Nonce": nonce_value,
                 "X-Verity-Signature": sig})
            return {"valid": ok, "replay_window_seconds": 300,
                    "nonce_consumed": True,
                    "delivery_status": "NOT_SENT_PERSISTENT_ONLY"}

        return self._transact(tenant_id, _fn)

    # --- B2B trust + registry -------------------------------------------------------
    def verify_b2b_trust(self, tenant_id, counterparty_hash, domain_scope,
                         dscr_ratio, on_time_payment_pct, dispute_rate_pct,
                         has_round_tripping_flag=False) -> dict:
        result = DotToDotB2BTrustLayer().verify_counterparty(
            counterparty_hash=req_str(counterparty_hash, "counterparty_hash", 24),
            domain_scope=req_str(domain_scope, "domain_scope", 32),
            dscr_ratio=_dec_precise(dscr_ratio, "dscr_ratio"),
            on_time_payment_pct=_dec_precise(on_time_payment_pct, "on_time_payment_pct"),
            dispute_rate_pct=_dec_precise(dispute_rate_pct, "dispute_rate_pct"),
            has_round_tripping_flag=req_bool(has_round_tripping_flag,
                                             "has_round_tripping_flag"))
        record = serialize(result)
        record["trust_score"] = f"{result.trust_score:.2f}"
        record["advisory_disclaimer_attached"] = (
            result.advisory_disclaimer is not None)

        def _fn(state, engine):
            rows = state.setdefault("trust_verifications", [])
            if not any(r.get("evidence_hash") == record["evidence_hash"]
                       for r in rows):
                rows.append(record)
            return record

        return self._transact(tenant_id, _fn)

    def evaluate_certification(self, tenant_id, module_code, partner_name,
                               version, gate_zero_float, gate_rls_zero_secret,
                               gate_uu_pdp_pii, gate_evidence_guard_v2,
                               gate_usage_metering, gross_fee_idr=None) -> dict:
        submission = FiveGateCertificationInput(
            module_code=req_str(module_code, "module_code", 64),
            partner_name=req_str(partner_name, "partner_name", 128),
            version=req_str(version, "version", 24),
            gate_zero_float=req_bool(gate_zero_float, "gate_zero_float"),
            gate_rls_zero_secret=req_bool(gate_rls_zero_secret,
                                          "gate_rls_zero_secret"),
            gate_uu_pdp_pii=req_bool(gate_uu_pdp_pii, "gate_uu_pdp_pii"),
            gate_evidence_guard_v2=req_bool(gate_evidence_guard_v2,
                                            "gate_evidence_guard_v2"),
            gate_usage_metering=req_bool(gate_usage_metering,
                                         "gate_usage_metering"))
        registry = VerityVerifiedMCPRegistry()
        record = registry.evaluate_and_register(submission)
        if gross_fee_idr is not None:
            record["revenue_split"] = registry.calculate_revenue_split(
                dec(gross_fee_idr, "gross_fee_idr"))

        def _fn(state, engine):
            certs = state.setdefault("certifications", {})
            key = f"{record['module_code']}@{record['version']}"
            existing = certs.get(key)
            if existing is not None:
                return {**existing, "idempotent_replay": True}
            certs[key] = record
            return {**record, "idempotent_replay": False}

        return self._transact(tenant_id, _fn)

    def list_certifications(self, tenant_id) -> dict:
        state = self.store.get_state(tenant_id)
        rows = list((state.get("certifications") or {}).values())
        return {"certifications": rows, "count": len(rows),
                "scope": "TENANT_SUBMISSIONS_ONLY",
                "certification_basis":
                    "SELF_ATTESTED_GATES_NOT_INDEPENDENT_AUDIT"}


def build_default_service(environ=None) -> DotOSService:
    env = os.environ if environ is None else environ
    if str(env.get("APP_ENV", "")).lower() == "production":
        # Fail-closed produksi: secret webhook wajib dan key demo/dev
        # dikenal ditolak, sebelum server menerima koneksi apa pun.
        secret = env.get("VERITY_REVERSE_MCP_WEBHOOK_SECRET") or ""
        if len(secret) < 16:
            raise SystemExit(
                "ERR_CONFIG: APP_ENV=production mewajibkan "
                "VERITY_REVERSE_MCP_WEBHOOK_SECRET >= 16 karakter.")
        raw = " ".join(str(env.get(k, "")) for k in
                       ("VERITY_API_KEYS_JSON", "VERITY_API_KEY",
                        "VERITY_STDIO_API_KEY"))
        if any(demo in raw for demo in _DEMO_KEYS):
            raise SystemExit(
                "ERR_CONFIG: API key demo/dev dilarang saat "
                "APP_ENV=production.")
    return DotOSService(ApiKeyAuthenticator.from_env(environ=env), environ=env)


def create_server(service: DotOSService, host: str = "127.0.0.1",
                  port: int = 8080, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc
    guard = guard or ProductionGuard("dot_os", HardeningConfig.from_env())
    mcp = FastMCP("verity-dot-os-mcp", host=host, port=port,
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
    async def get_dot_os_capability_map(ctx: Context) -> dict:
        """Peta kemampuan Dot-OS: tool baru server ini vs duplikat zip yang dipetakan ke Gateway/Marketing/Swarm existing."""
        return await _run(ctx, "get_dot_os_capability_map",
                          service.get_capability_map)

    @mcp.tool()
    async def run_dot_what_if_briefing(
            ctx: Context, baseline: dict, delta_admin_fee_rate: str,
            delta_voucher_rate: str, draft_voice_script: str | None = None,
            business_name: str | None = None) -> dict:
        """Simulasi what-if Decimal + briefing terverifikasi EvidenceGuard dari baseline eksplisit pemanggil {gmv_idr,hpp_rate,admin_fee_rate,shipping_rate,return_rate,fixed_ad_spend_idr} string desimal."""
        return await _run(ctx, "run_dot_what_if_briefing", lambda t:
            service.run_what_if_briefing(t, baseline, delta_admin_fee_rate,
                                         delta_voucher_rate,
                                         draft_voice_script, business_name))

    @mcp.tool()
    async def evaluate_reverse_mcp_trigger(
            ctx: Context, trigger_code: str, domain_source: str,
            entity_ref: str, impact_idr: str, proposed_action: str,
            min_impact_idr: str = "0", max_sla_days: int | None = None,
            sla_days_left: int | None = None, cooldown_seconds: int = 3600,
            draft_message: str | None = None,
            idempotency_key: str | None = None,
            extra_metadata: dict | None = None) -> dict:
        """Evaluasi trigger Reverse-MCP: alert/HITL persisten tenant-scoped + fencing_token sekali pakai; TIDAK mengirim email/WhatsApp/webhook. Nilai uang string desimal."""
        return await _run(ctx, "evaluate_reverse_mcp_trigger", lambda t:
            service.evaluate_trigger(
                t, trigger_code, domain_source, entity_ref, impact_idr,
                proposed_action, min_impact_idr, max_sla_days, sla_days_left,
                cooldown_seconds, draft_message, idempotency_key,
                extra_metadata))

    @mcp.tool()
    async def approve_reverse_mcp_hitl(
            ctx: Context, canonical_incident_key: str, fencing_token: str,
            decision: str = "APPROVED") -> dict:
        """Putuskan tiket HITL Reverse-MCP tepat sekali; identitas dari principal terautentikasi ber-role approver, token bekas ditolak."""
        return await _run_principal(ctx, "approve_reverse_mcp_hitl", lambda pr:
            service.approve_hitl(pr.tenant_id, canonical_incident_key,
                                 fencing_token, principal=pr,
                                 decision=decision))

    @mcp.tool()
    async def list_reverse_mcp_alerts(ctx: Context,
                                      status: str | None = None,
                                      limit: int = 50) -> dict:
        """Daftar alert Reverse-MCP persisten tenant ini (opsional filter status PENDING_APPROVAL/APPROVED/REJECTED)."""
        return await _run(ctx, "list_reverse_mcp_alerts", lambda t:
            service.list_alerts(t, status, limit))

    @mcp.tool()
    async def verify_reverse_mcp_webhook_signature(
            ctx: Context, payload_json: str, timestamp: str,
            signature: str, nonce: str) -> dict:
        """Verifikasi HMAC-SHA256 + nonce sekali pakai anti-replay 300 detik (signature v1=<hex>); replay nonce ditolak persisten."""
        return await _run(ctx, "verify_reverse_mcp_webhook_signature",
                          lambda t: service.verify_signature(
                              t, payload_json, timestamp, signature, nonce))

    @mcp.tool()
    async def verify_b2b_counterparty_trust(
            ctx: Context, counterparty_hash: str, domain_scope: str,
            dscr_ratio: str, on_time_payment_pct: str,
            dispute_rate_pct: str,
            has_round_tripping_flag: bool = False) -> dict:
        """Skor trust B2B deterministik dari counterparty_hash CP_HASH_<16hex> saja (PII mentah ditolak); pajak/kredit advisory-only. Rasio string desimal."""
        return await _run(ctx, "verify_b2b_counterparty_trust", lambda t:
            service.verify_b2b_trust(t, counterparty_hash, domain_scope,
                                     dscr_ratio, on_time_payment_pct,
                                     dispute_rate_pct,
                                     has_round_tripping_flag))

    @mcp.tool()
    async def evaluate_mcp_registry_certification(
            ctx: Context, module_code: str, partner_name: str, version: str,
            gate_zero_float: bool, gate_rls_zero_secret: bool,
            gate_uu_pdp_pii: bool, gate_evidence_guard_v2: bool,
            gate_usage_metering: bool,
            gross_fee_idr: str | None = None) -> dict:
        """Registry sertifikasi 5 gerbang ATTESTASI MANDIRI pengirim (bukan audit independen), bagi hasil 70/30; gross_fee_idr opsional string desimal."""
        return await _run(ctx, "evaluate_mcp_registry_certification",
                          lambda t: service.evaluate_certification(
                              t, module_code, partner_name, version,
                              gate_zero_float, gate_rls_zero_secret,
                              gate_uu_pdp_pii, gate_evidence_guard_v2,
                              gate_usage_metering, gross_fee_idr))

    @mcp.tool()
    async def list_mcp_registry_certifications(ctx: Context) -> dict:
        """Daftar sertifikasi registry yang diajukan tenant ini (atestasi mandiri, bukan audit independen)."""
        return await _run(ctx, "list_mcp_registry_certifications",
                          service.list_certifications)

    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Dot-OS + Reverse-MCP MCP Server",
        env_prefix="VERITY_DOT_OS_MCP", default_port=8080,
        build_service=build_default_service, create_server=create_server,
        argv=argv, pillar="dot_os")


if __name__ == "__main__":
    main()
