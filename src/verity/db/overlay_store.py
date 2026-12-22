"""Store PostgreSQL untuk laporan/state server MCP overlay (migrasi 0010+0011).

Antarmuka sama dengan ``FilePillarStore`` untuk operasi yang dipakai overlay
(``save_run``/``get_run``/``get_state``/``save_state``) agar service tidak
berubah: tanpa ``DATABASE_URL`` tetap store berkas, dengan ``DATABASE_URL``
laporan/state masuk PostgreSQL tenant-scoped di bawah RLS
(``app.current_tenant_id`` diset per transaksi).

Selain payload laporan (0010), baris ternormalisasi ditulis ke tabel
domain 0006-0009 dalam transaksi yang sama (migrasi 0011): findings/
snapshot/pajak Compliance, aplikasi/mutasi/scorecard Lead Risk, ad-spend/
run/findings Marketing (run+findings hanya bila periode audit diberikan —
schema mewajibkan periode dan server tidak mengarangnya), serta antrean
HITL/recovery/schema-drift Swarm dari state. Semua insert idempotent
(ON CONFLICT DO NOTHING / upsert status). Tabel yang input server tidak
punya datanya (katalog marketplace, bundle, watcher, rule-pack global,
policy underwriting, rule version compliance) tidak ditulis — dinyatakan
jujur di README, bukan diisi karangan.

Tenant PostgreSQL adalah UUID (tabel ``tenants``); tenant non-UUID dengan
DATABASE_URL gagal jelas (ERR_CONFIG) — tidak diam-diam jatuh ke berkas,
karena itu akan menyembunyikan salah konfigurasi deploy.
"""
from __future__ import annotations

import json
import os
import re
import uuid

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def normalize_database_url(url: str) -> str:
    """URL SQLAlchemy async -> URL psycopg sinkron."""
    for prefix in ("postgresql+asyncpg://", "postgresql+psycopg://",
                   "postgres+asyncpg://", "postgres+psycopg://"):
        if url.startswith(prefix):
            return "postgresql://" + url[len(prefix):]
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://"):]
    return url


def require_uuid_tenant(tenant_id: str) -> str:
    try:
        return str(uuid.UUID(str(tenant_id)))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(
            "ERR_CONFIG: DATABASE_URL terisi tetapi tenant_id bukan UUID "
            "terdaftar di tabel tenants; persistensi PostgreSQL overlay "
            "mewajibkan tenant UUID (mis. dari resolusi API key PostgreSQL)."
        ) from exc


class PostgresOverlayStore:
    """Persistensi laporan/state overlay ke PostgreSQL di bawah RLS."""

    def __init__(self, namespace: str, database_url: str):
        self.namespace = namespace
        self._url = normalize_database_url(database_url)

    @classmethod
    def from_env(cls, namespace: str, environ=None):
        env = os.environ if environ is None else environ
        url = env.get("DATABASE_URL")
        return cls(namespace, url) if url else None

    def _connect(self, tenant_id: str):
        import psycopg

        tenant_uuid = require_uuid_tenant(tenant_id)
        conn = psycopg.connect(self._url)
        conn.execute(
            "SELECT set_config('app.current_tenant_id', %s, false)",
            (tenant_uuid,))
        return conn, tenant_uuid

    # --- laporan -------------------------------------------------------------
    def save_run(self, tenant_id: str, audit_payload: dict,
                 run_id: str | None = None,
                 normalized: dict | None = None) -> str:
        run_id = run_id or str(uuid.uuid4())
        if not _RUN_ID_RE.match(run_id):
            raise ValueError("audit_run_id tidak valid")
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            with conn.transaction():
                conn.execute(
                    "INSERT INTO overlay_audit_reports "
                    "(tenant_id, namespace, report_id, payload, "
                    " evidence_bundle_hash) VALUES (%s, %s, %s, %s::jsonb, %s) "
                    "ON CONFLICT (tenant_id, namespace, report_id) DO UPDATE "
                    "SET payload = EXCLUDED.payload, "
                    "    evidence_bundle_hash = EXCLUDED.evidence_bundle_hash, "
                    "    updated_at = clock_timestamp()",
                    (tenant_uuid, self.namespace, run_id,
                     json.dumps(audit_payload, ensure_ascii=False, sort_keys=True),
                     audit_payload.get("evidence_bundle_hash") or None))
                if normalized:
                    self._write_normalized(conn, tenant_uuid, run_id,
                                           audit_payload, normalized)
        return run_id

    def get_run(self, tenant_id: str, audit_run_id: str) -> dict | None:
        if not audit_run_id or not _RUN_ID_RE.match(str(audit_run_id)):
            return None
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            row = conn.execute(
                "SELECT payload FROM overlay_audit_reports "
                "WHERE tenant_id = %s AND namespace = %s AND report_id = %s",
                (tenant_uuid, self.namespace, str(audit_run_id))).fetchone()
        if row is None:
            return None
        payload = row[0]
        return payload if isinstance(payload, dict) else json.loads(payload)

    def list_runs(self, tenant_id: str, limit: int = 20, offset: int = 0,
                  id_field: str = "audit_run_id") -> dict:
        """Metadata laporan tenant+namespace ini di bawah RLS; tanpa payload penuh."""
        from verity.mcp_server.p0_common import run_summary, validate_pagination

        validate_pagination(limit, offset)
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            total = conn.execute(
                "SELECT count(*) FROM overlay_audit_reports "
                "WHERE tenant_id = %s AND namespace = %s",
                (tenant_uuid, self.namespace)).fetchone()[0]
            rows = conn.execute(
                "SELECT report_id, payload, updated_at FROM overlay_audit_reports "
                "WHERE tenant_id = %s AND namespace = %s "
                "ORDER BY updated_at DESC, report_id DESC LIMIT %s OFFSET %s",
                (tenant_uuid, self.namespace, limit, offset)).fetchall()
        runs = []
        for report_id, payload, updated_at in rows:
            result = payload if isinstance(payload, dict) else json.loads(payload)
            runs.append(run_summary(
                report_id, updated_at.isoformat() if updated_at else None,
                result, id_field))
        return {"runs": runs, "total": int(total), "limit": limit,
                "offset": offset, "has_more": offset + len(runs) < int(total)}

    def latest_run(self, tenant_id: str) -> dict | None:
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            row = conn.execute(
                "SELECT report_id, payload, updated_at FROM overlay_audit_reports "
                "WHERE tenant_id = %s AND namespace = %s "
                "ORDER BY updated_at DESC LIMIT 1",
                (tenant_uuid, self.namespace)).fetchone()
        if row is None:
            return None
        payload = row[1] if isinstance(row[1], dict) else json.loads(row[1])
        return {"report_id": row[0], "result": payload,
                "stored_at": row[2].isoformat() if row[2] else None}

    # --- state tenant (swarm HITL/recovery/canary) ----------------------------
    def get_state(self, tenant_id: str) -> dict:
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            row = conn.execute(
                "SELECT state FROM overlay_tenant_state "
                "WHERE tenant_id = %s AND namespace = %s",
                (tenant_uuid, self.namespace)).fetchone()
        if row is None:
            return {}
        state = row[0]
        return state if isinstance(state, dict) else json.loads(state)

    def _save_state_conn(self, conn, tenant_uuid: str, state: dict) -> None:
        conn.execute(
            "INSERT INTO overlay_tenant_state (tenant_id, namespace, state) "
            "VALUES (%s, %s, %s::jsonb) "
            "ON CONFLICT (tenant_id, namespace) DO UPDATE "
            "SET state = EXCLUDED.state, updated_at = clock_timestamp()",
            (tenant_uuid, self.namespace,
             json.dumps(state, ensure_ascii=False, sort_keys=True)))
        if self.namespace == "swarm":
            self._sync_swarm_state(conn, tenant_uuid, state)
        if self.namespace == "dot_os":
            self._sync_dot_os_state(conn, tenant_uuid, state)

    def _state_lock(self, conn, tenant_uuid: str) -> None:
        # Serialisasi baca-ubah-tulis state per (namespace, tenant) antar
        # proses/instance: penulis kedua menunggu transaksi pertama commit,
        # jadi tidak ada update yang hilang.
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtext(%s))",
            (f"overlay-state:{self.namespace}:{tenant_uuid}",))

    def save_state(self, tenant_id: str, state: dict) -> None:
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            with conn.transaction():
                self._state_lock(conn, tenant_uuid)
                self._save_state_conn(conn, tenant_uuid, state)

    def update_state(self, tenant_id: str, mutator) -> dict:
        """Baca-ubah-tulis state dalam satu transaksi terkunci advisory."""
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            with conn.transaction():
                self._state_lock(conn, tenant_uuid)
                row = conn.execute(
                    "SELECT state FROM overlay_tenant_state "
                    "WHERE tenant_id = %s AND namespace = %s FOR UPDATE",
                    (tenant_uuid, self.namespace)).fetchone()
                if row is None:
                    state = {}
                else:
                    state = row[0] if isinstance(row[0], dict) \
                        else json.loads(row[0])
                mutator(state)
                self._save_state_conn(conn, tenant_uuid, state)
                return state

    # --- baris ternormalisasi domain 0006-0009 (migrasi 0011) ----------------
    def _write_normalized(self, conn, tenant_uuid, run_id, payload, norm):
        handler = {
            "compliance": self._norm_compliance,
            "lead_risk": self._norm_lead_risk,
            "marketing": self._norm_marketing,
        }.get(self.namespace)
        if handler is not None:
            handler(conn, tenant_uuid, run_id, payload, norm)

    @staticmethod
    def _uuid_or_none(value):
        try:
            return str(uuid.UUID(str(value)))
        except (ValueError, AttributeError, TypeError):
            return None

    def _norm_compliance(self, conn, tenant_uuid, run_id, payload, norm):
        run_uuid = self._uuid_or_none(run_id)
        as_of = norm.get("as_of_date")
        for i, snap in enumerate(norm.get("sla_snapshots", [])):
            conn.execute(
                "INSERT INTO compliance_sla_snapshots (tenant_id, "
                "audit_run_id, source_row_key, store_code, seller_tier, "
                "lsr_pct, nfr_pct, quarterly_penalty_points, "
                "estimated_penalty_exposure, as_of_date) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, audit_run_id, source_row_key) "
                "DO NOTHING",
                (tenant_uuid, run_uuid, f"sla:{i}:{snap['store_code']}",
                 snap["store_code"], snap["seller_tier"], snap["lsr_pct"],
                 snap["nfr_pct"], snap["quarterly_penalty_points"],
                 snap["estimated_penalty_exposure"], as_of))
        for i, item in enumerate(norm.get("listings", [])):
            conn.execute(
                "INSERT INTO listing_compliance_snapshots (tenant_id, "
                "audit_run_id, source_row_key, sku_code, channel, "
                "permit_type, permit_number_masked, permit_expiry_date, "
                "is_active_listing, lsr_pct, nfr_pct) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL,NULL) "
                "ON CONFLICT (tenant_id, audit_run_id, source_row_key) "
                "WHERE audit_run_id IS NOT NULL AND source_row_key IS NOT NULL "
                "DO NOTHING",
                (tenant_uuid, run_uuid, f"listing:{i}:{item['sku_code']}",
                 item["sku_code"], item.get("channel"),
                 item.get("permit_type"), item.get("permit_number_masked"),
                 item.get("permit_expiry_date"),
                 bool(item.get("is_active_listing", True))))
        for i, tx in enumerate(norm.get("tax_items", [])):
            conn.execute(
                "INSERT INTO tax_withholding_records (tenant_id, "
                "audit_run_id, source_row_key, invoice_ref, "
                "counterparty_npwp_masked, counterparty_hash, gross_amount, "
                "expected_tax, withheld_tax, has_bupot_evidence, tax_scheme, "
                "has_suket_umkm) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, audit_run_id, source_row_key) "
                "WHERE audit_run_id IS NOT NULL AND source_row_key IS NOT NULL "
                "DO NOTHING",
                (tenant_uuid, run_uuid, f"tax:{i}:{tx['invoice_ref']}",
                 tx["invoice_ref"], tx.get("counterparty_npwp_masked"),
                 tx["counterparty_hash"], tx["gross_amount"],
                 tx["expected_tax"], tx["withheld_tax"],
                 bool(tx.get("has_bupot_evidence", True)),
                 tx.get("tax_scheme"), bool(tx.get("has_suket_umkm", False))))
        for f in payload.get("findings", []):
            conn.execute(
                "INSERT INTO compliance_findings (tenant_id, audit_run_id, "
                "canonical_incident_key, category, severity, "
                "exposure_amount, rule_version, advisory_disclaimer) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, canonical_incident_key) DO NOTHING",
                (tenant_uuid, run_uuid, f["canonical_incident_key"],
                 f["category"], f["severity"], f["exposure_amount"],
                 f["rule_version"],
                 payload.get("advisory_disclaimer", "")))

    def _norm_lead_risk(self, conn, tenant_uuid, run_id, payload, norm):
        app = norm.get("application", {})
        scorecard_uuid = self._uuid_or_none(run_id)
        row = conn.execute(
            "INSERT INTO b2b_prospect_applications (tenant_id, "
            "source_report_id, prospect_code, entity_type, "
            "counterparty_hash, npwp_masked, bank_account_masked, has_nib, "
            "has_uu_pdp_consent, requested_credit_limit) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (tenant_id, source_report_id) "
            "WHERE source_report_id IS NOT NULL DO NOTHING RETURNING id",
            (tenant_uuid, scorecard_uuid, app.get("prospect_code"),
             app.get("entity_type"), payload.get("counterparty_hash"),
             payload.get("npwp_masked"), payload.get("bank_account_masked"),
             bool(app.get("has_nib", False)),
             bool(app.get("has_uu_pdp_consent", False)),
             app.get("requested_credit_limit"))).fetchone()
        if row is None:
            row = conn.execute(
                "SELECT id FROM b2b_prospect_applications "
                "WHERE tenant_id = %s AND source_report_id = %s",
                (tenant_uuid, scorecard_uuid)).fetchone()
        application_id = row[0]
        for m in norm.get("mutations", []):
            conn.execute(
                "INSERT INTO applicant_bank_mutations (tenant_id, "
                "application_id, source_txn_id, txn_timestamp, direction, "
                "amount, counterparty_hash, is_own_account_sweep) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, application_id, source_txn_id) "
                "WHERE source_txn_id IS NOT NULL DO NOTHING",
                (tenant_uuid, application_id, m["txn_id"], m["timestamp"],
                 m["direction"], m["amount"], m["counterparty_hash"],
                 bool(m.get("is_own_account_sweep", False))))
        conn.execute(
            "INSERT INTO lead_scorecards (id, tenant_id, application_id, "
            "dscr_ratio, composite_score, recommended_limit, "
            "recommended_top_days, advisory_decision, advisory_disclaimer) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (id) DO NOTHING",
            (scorecard_uuid, tenant_uuid, application_id,
             payload["dscr_ratio"], payload["composite_score"],
             payload["safe_credit_limit"], payload["recommended_top_days"],
             payload["advisory_decision"],
             payload.get("advisory_disclaimer", "")))

    def _norm_marketing(self, conn, tenant_uuid, run_id, payload, norm):
        run_uuid = self._uuid_or_none(run_id)
        for i, c in enumerate(norm.get("campaigns", [])):
            conn.execute(
                "INSERT INTO marketing_ad_spend_records (tenant_id, "
                "audit_run_id, source_row_key, channel, campaign_id, "
                "sku_code, ad_spend, attributed_gmv, affiliate_commission, "
                "voucher_subsidy, cogs_and_packaging, platform_fee, "
                "days_of_stock_cover) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,"
                "%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, audit_run_id, source_row_key) "
                "WHERE audit_run_id IS NOT NULL AND source_row_key IS NOT NULL "
                "DO NOTHING",
                (tenant_uuid, run_uuid,
                 f"campaign:{i}:{c['campaign_id']}:{c['sku_code']}",
                 c["channel"], c["campaign_id"], c["sku_code"],
                 c["ad_spend"], c["attributed_gmv"],
                 c.get("affiliate_commission", "0"),
                 c.get("voucher_subsidy", "0"),
                 c.get("cogs_and_packaging"), c.get("platform_fee"),
                 c.get("days_of_stock_cover")))
        period_start, period_end = norm.get("period_start"), norm.get("period_end")
        if not period_start or not period_end:
            # Schema run/findings mewajibkan periode audit; input tool lama
            # tidak membawanya dan periode tidak dikarang. Ad-spend di atas
            # tetap tertulis; payload 0010 tetap sumber laporan lengkap.
            return
        conn.execute(
            "INSERT INTO marketing_audit_runs (id, tenant_id, "
            "audit_period_start, audit_period_end, total_ad_spend, "
            "total_ad_waste, stockout_burn_amount, "
            "negative_margin_burn_amount, affiliate_leak_amount, total_gmv, "
            "effective_ad_spend, evidence_bundle_hash) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (id) DO NOTHING",
            (run_uuid, tenant_uuid, period_start, period_end,
             payload["total_ad_spend"], payload["total_ad_waste"],
             payload["stockout_burn_amount"],
             payload["negative_margin_burn_amount"],
             payload["affiliate_leak_amount"], payload.get("total_gmv"),
             payload.get("effective_ad_spend"),
             payload.get("evidence_bundle_hash") or None))
        for f in payload.get("findings", []):
            conn.execute(
                "INSERT INTO marketing_findings (tenant_id, audit_run_id, "
                "category, campaign_id, sku_code, waste_amount, channel, "
                "reported_roas, true_contribution_margin, "
                "recommended_action) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, audit_run_id, category, "
                "campaign_id, sku_code) DO NOTHING",
                (tenant_uuid, run_uuid, f["category"], f["campaign_id"],
                 f["sku_code"], f["waste_amount"], f.get("channel"),
                 f.get("reported_roas"), f.get("true_contribution_margin"),
                 f.get("recommended_action")))

    def _sync_swarm_state(self, conn, tenant_uuid, state: dict) -> None:
        """Sinkronkan state swarm ke tabel domain 0008-0009 (idempotent)."""
        for entry in (state.get("hitl_queue") or {}).values():
            if not isinstance(entry, dict) or not entry.get("idempotency_key") \
                    or not entry.get("agent_name") \
                    or not entry.get("action_type"):
                # Entri state lama/tidak lengkap tetap hidup di payload
                # state; baris ternormalisasi hanya untuk entri lengkap.
                continue
            conn.execute(
                "INSERT INTO hitl_approval_queue (tenant_id, "
                "idempotency_key, fencing_token, agent_name, action_type, "
                "estimated_impact_idr, status, approved_by) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, idempotency_key) DO UPDATE SET "
                "status = EXCLUDED.status, "
                "approved_by = EXCLUDED.approved_by",
                (tenant_uuid, entry["idempotency_key"],
                 self._uuid_or_none(entry.get("fencing_token")),
                 entry["agent_name"], entry["action_type"],
                 entry.get("estimated_impact_idr", "0"),
                 entry.get("status", "PENDING_APPROVAL"),
                 entry.get("approved_by")))
        for ticket in (state.get("recovery_tickets") or {}).values():
            if not isinstance(ticket, dict) \
                    or not ticket.get("claim_reference_no") \
                    or ticket.get("claimed_amount") is None:
                continue
            conn.execute(
                "INSERT INTO recovery_ledger_events (tenant_id, ticket_id, "
                "claim_reference_no, current_status, claimed_amount, "
                "recovered_amount, bank_mutation_ref, fencing_token, "
                "reconciled_at, updated_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,clock_timestamp()) "
                "ON CONFLICT (tenant_id, claim_reference_no) DO UPDATE SET "
                "current_status = EXCLUDED.current_status, "
                "recovered_amount = EXCLUDED.recovered_amount, "
                "bank_mutation_ref = EXCLUDED.bank_mutation_ref, "
                "reconciled_at = EXCLUDED.reconciled_at, "
                "updated_at = clock_timestamp()",
                (tenant_uuid, self._uuid_or_none(ticket.get("ticket_id")),
                 ticket["claim_reference_no"],
                 ticket.get("state", "PENDING_APPROVAL"),
                 ticket["claimed_amount"],
                 ticket.get("recovered_amount", "0"),
                 ticket.get("bank_mutation_ref"),
                 self._uuid_or_none(ticket.get("fencing_token")),
                 ticket.get("reconciled_at")))
        canary = state.get("canary") or {}
        for item in canary.get("quarantine", []):
            if not isinstance(item, dict):
                continue
            conn.execute(
                "INSERT INTO schema_drift_events (tenant_id, source_channel, "
                "source_job_id, unrecognized_headers) "
                "VALUES (%s,%s,%s,%s::jsonb) "
                "ON CONFLICT (tenant_id, source_channel, source_job_id) "
                "WHERE source_job_id IS NOT NULL DO NOTHING",
                (tenant_uuid, item.get("channel"), item.get("job_id"),
                 json.dumps(item.get("headers", []))))


    def _sync_dot_os_state(self, conn, tenant_uuid, state: dict) -> None:
        """Sinkronkan state Dot-OS ke tabel 0012-0013 (idempotent).

        Trigger rules di-upsert per (tenant, trigger_code); log dispatch
        append-only di-insert per transisi history (ON CONFLICT DO
        NOTHING pada kunci unik migrasi 0013); verifikasi trust
        append-only per evidence_hash; sertifikasi registry insert-only
        (baris pertama menang, tenant tidak bisa menimpa modul partner).
        """
        for rule in (state.get("trigger_rules") or {}).values():
            if not isinstance(rule, dict) or not rule.get("trigger_code"):
                continue
            conn.execute(
                "INSERT INTO reverse_mcp_trigger_rules (tenant_id, "
                "trigger_code, domain_source, min_impact_idr, max_sla_days, "
                "cooldown_seconds, is_active) VALUES (%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, trigger_code) DO UPDATE SET "
                "domain_source = EXCLUDED.domain_source, "
                "min_impact_idr = EXCLUDED.min_impact_idr, "
                "max_sla_days = EXCLUDED.max_sla_days, "
                "cooldown_seconds = EXCLUDED.cooldown_seconds, "
                "is_active = EXCLUDED.is_active, "
                "updated_at = clock_timestamp()",
                (tenant_uuid, rule["trigger_code"],
                 rule.get("domain_source", ""), rule.get("min_impact_idr", "0"),
                 rule.get("max_sla_days"), rule.get("cooldown_seconds", 3600),
                 bool(rule.get("is_active", True))))
        tickets = ((state.get("reverse_mcp") or {}).get("hitl_tickets")
                   or {})
        for incident_key, ticket in tickets.items():
            if not isinstance(ticket, dict) or not ticket.get("fencing_token"):
                continue
            for event in ticket.get("history") or []:
                conn.execute(
                    "INSERT INTO reverse_mcp_dispatch_logs (tenant_id, "
                    "trigger_code, domain_source, entity_ref, "
                    "canonical_incident_key, fencing_token, hitl_status, "
                    "impact_idr, proposed_action, message, "
                    "advisory_disclaimer_attached, evidence_hash, actor_id) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                    "ON CONFLICT (tenant_id, canonical_incident_key, "
                    "fencing_token, hitl_status) DO NOTHING",
                    (tenant_uuid, ticket.get("trigger_code", ""),
                     ticket.get("domain_source", ""),
                     ticket.get("entity_ref", ""), incident_key,
                     int(ticket["fencing_token"]), event.get("status"),
                     ticket.get("impact_idr", "0"),
                     ticket.get("proposed_action", ""),
                     ticket.get("message", ""),
                     bool(ticket.get("advisory_disclaimer_attached")),
                     event.get("evidence_hash")
                     or ticket.get("evidence_hash", ""),
                     event.get("actor_id")))
        for row in state.get("trust_verifications") or []:
            if not isinstance(row, dict) or not row.get("evidence_hash"):
                continue
            conn.execute(
                "INSERT INTO dot_to_dot_trust_verifications (tenant_id, "
                "counterparty_hash, domain_scope, trust_score, risk_tier, "
                "advisory_disclaimer_attached, evidence_hash) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (tenant_id, evidence_hash) DO NOTHING",
                (tenant_uuid, row["counterparty_hash"], row["domain_scope"],
                 row["trust_score"], row["risk_tier"],
                 bool(row.get("advisory_disclaimer_attached")),
                 row["evidence_hash"]))
        for record in (state.get("certifications") or {}).values():
            if not isinstance(record, dict) or not record.get("module_code"):
                continue
            gates = record.get("gates") or {}
            conn.execute(
                "INSERT INTO verified_mcp_registry_certifications "
                "(module_code, version, partner_name, gate_zero_float, "
                "gate_rls_zero_secret, gate_uu_pdp_pii, "
                "gate_evidence_guard_v2, gate_usage_metering, "
                "certification_status, revenue_share_creator_pct, "
                "revenue_share_platform_pct, certificate_hash) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (module_code, version) DO NOTHING",
                (record["module_code"], record["version"],
                 record["partner_name"], bool(gates.get("gate_zero_float")),
                 bool(gates.get("gate_rls_zero_secret")),
                 bool(gates.get("gate_uu_pdp_pii")),
                 bool(gates.get("gate_evidence_guard_v2")),
                 bool(gates.get("gate_usage_metering")),
                 record.get("certification_status", "PENDING"),
                 record.get("revenue_share_creator_pct", "70.00"),
                 record.get("revenue_share_platform_pct", "30.00"),
                 record["certificate_hash"]))

    def save_benchmark(self, tenant_id: str, result: dict) -> None:
        """Persistensikan persentil benchmark (k-anonymity ditegakkan domain)."""
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            with conn.transaction():
                conn.execute(
                    "INSERT INTO industry_benchmark_percentiles "
                    "(category_code, metric_name, tenant_sample_count, "
                    "p25, p50, p75, p90) VALUES (%s,%s,%s,%s,%s,%s,%s) "
                    "ON CONFLICT (category_code, metric_name) DO UPDATE SET "
                    "tenant_sample_count = EXCLUDED.tenant_sample_count, "
                    "p25 = EXCLUDED.p25, p50 = EXCLUDED.p50, "
                    "p75 = EXCLUDED.p75, p90 = EXCLUDED.p90, "
                    "computed_at = clock_timestamp()",
                    (result["category_code"], result["metric_name"],
                     int(result["tenant_sample_count"]), str(result["p25"]),
                     str(result["p50"]), str(result["p75"]),
                     str(result["p90"])))
