"""Pembaca read-only hasil audit persisten ketiga pilar untuk Gateway.

Gateway tidak lagi menerima state injeksi manual: ia membaca audit run
terbaru tenant terautentikasi dari store file tenant-scoped yang sama
dengan pilar penulisnya di bawah ``VERITY_DATA_DIR``:

- Marketplace: ``<data_dir>/<sha256(tenant)>/runs/*.json``
  (namespace akar; ``<data_dir>/marketplace/...`` juga diterima).
- Finance: ``<data_dir>/finance/<sha256(tenant)>/runs/*.json``.
- Inventory: ``<data_dir>/inventory/<sha256(tenant)>/runs/*.json``.

Root per pilar dapat dioverride env (``VERITY_MARKETPLACE_DATA_DIR`` /
``VERITY_FINANCE_DATA_DIR`` / ``VERITY_INVENTORY_DATA_DIR``) untuk deploy
volume terpisah per pilar. Bila ``DATABASE_URL`` terisi dan tenant adalah
UUID terdaftar, audit run PostgreSQL (``audit_runs`` /
``finance_audit_runs`` / ``inventory_audit_runs`` + findings, di bawah RLS)
juga dibaca dan run terbaru (berkas vs PostgreSQL) yang dipakai; ringkasan
PostgreSQL tidak memuat semua metrik berkas (mis. omzet/laba Marketplace)
dan kekurangannya dinyatakan di completeness, tidak diisi nol diam-diam
sebagai fakta. Pembaca ini murni membaca: tidak membuat direktori, tidak
menulis, tidak mengubah data pilar. Run yang tenant-nya tidak cocok dengan
tenant terautentikasi selalu dilewati (isolasi tenant), dan pilar tanpa run
dinyatakan jujur ``MISSING`` — angka tidak dikarang.
"""
import hashlib
import json
import os
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

from verity_gateway.domain.aggregator import (
    FinanceSnapshot,
    InventorySnapshot,
    MarketplaceSnapshot,
    TenantPulseState,
    UrgentActionItem,
)

PILLARS = ("marketplace", "finance", "inventory")
_ENV_ROOT = {
    "marketplace": "VERITY_MARKETPLACE_DATA_DIR",
    "finance": "VERITY_FINANCE_DATA_DIR",
    "inventory": "VERITY_INVENTORY_DATA_DIR",
}


def _dec(value) -> Decimal:
    try:
        return Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError):
        return Decimal("0.00")


def _tenant_dir_name(tenant_id: str) -> str:
    return hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()


class PillarRunReader:
    """Baca audit run terbaru per pilar untuk satu tenant (read-only)."""

    def __init__(self, data_dir: str | Path | None = None, environ=None):
        env = os.environ if environ is None else environ
        self._env = env
        self.data_dir = Path(data_dir) if data_dir is not None else Path(
            env.get("VERITY_DATA_DIR") or ".verity_data")

    def _candidate_roots(self, pillar: str) -> list[Path]:
        override = self._env.get(_ENV_ROOT[pillar])
        base = Path(override) if override else self.data_dir
        if pillar == "marketplace":
            # Store Marketplace historis di akar data dir; namespace
            # eksplisit diterima juga agar deploy seragam tetap terbaca.
            return [base, base / "marketplace"]
        # Finance/Inventory hanya namespace-nya sendiri: akar data dir
        # adalah store Marketplace, membacanya sebagai pilar lain akan
        # mencampur run antar pilar.
        if base.name == pillar:
            return [base]
        return [base / pillar]

    def latest_run(self, pillar: str, tenant_id: str,
                   period_month: str | None = None) -> dict | None:
        """Run terbaru pilar untuk tenant; None bila belum ada audit."""
        tenant_dir = _tenant_dir_name(tenant_id)
        candidates: list[tuple[int, Path]] = []
        for root in self._candidate_roots(pillar):
            runs_dir = root / tenant_dir / "runs"
            if not runs_dir.is_dir():
                continue
            for path in runs_dir.glob("*.json"):
                try:
                    candidates.append((path.stat().st_mtime_ns, path))
                except OSError:
                    continue
        for _mtime_ns, path in sorted(candidates, reverse=True):
            try:
                entry = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(entry, dict):
                continue
            # Isolasi tenant: run milik tenant lain tidak pernah dipakai,
            # sekalipun berkasnya berada di direktori tenant ini.
            if entry.get("tenant_id") not in (None, tenant_id):
                continue
            result = entry.get("result") if isinstance(entry.get("result"), dict) else entry
            if result.get("tenant_id") not in (None, tenant_id):
                continue
            period_start, period_end = _run_period(result)
            if period_month and not (
                    (period_start or "").startswith(period_month)
                    or (period_end or "").startswith(period_month)):
                continue
            return {
                "pillar": pillar,
                "audit_run_id": result.get("audit_run_id") or path.stem,
                "result": result,
                "period_start": period_start,
                "period_end": period_end,
                "stored_at": datetime.fromtimestamp(
                    path.stat().st_mtime, tz=timezone.utc).isoformat(),
                "source": f"store lokal pilar {pillar} (VERITY_DATA_DIR)",
            }
        return None

    # --- audit PostgreSQL (bila DATABASE_URL terisi) ---------------------------
    def _pg_latest_run(self, pillar: str, tenant_id: str,
                       period_month: str | None = None) -> dict | None:
        url = self._env.get("DATABASE_URL")
        if not url:
            return None
        import uuid as _uuid

        try:
            tenant_uuid = str(_uuid.UUID(str(tenant_id)))
        except (ValueError, AttributeError, TypeError):
            return None
        import psycopg

        from verity.db.overlay_store import normalize_database_url

        period_filter = ""
        params: list = [tenant_uuid]
        queries = {
            "marketplace": (
                "SELECT id, period_start, period_end, total_orders_audited, "
                "total_leakage_idr, evidence_bundle_hash, created_at "
                "FROM audit_runs WHERE tenant_id = %s AND status = 'COMPLETED'"),
            "finance": (
                "SELECT audit_run_id, period_start, period_end, "
                "total_direct_leakage_idr, overdue_ar_idr, "
                "evidence_bundle_hash, created_at FROM finance_audit_runs "
                "WHERE tenant_id = %s AND status = 'COMPLETED'"),
            "inventory": (
                "SELECT id, audit_period_start, audit_period_end, "
                "total_direct_leakage_idr, dead_stock_capital_idr, "
                "stockout_revenue_risk_idr, evidence_bundle_hash, created_at "
                "FROM inventory_audit_runs "
                "WHERE tenant_id = %s AND status = 'COMPLETED'"),
        }
        start_col = "audit_period_start" if pillar == "inventory" else "period_start"
        end_col = "audit_period_end" if pillar == "inventory" else "period_end"
        if period_month:
            period_filter = (f" AND (to_char({start_col}, 'YYYY-MM') = %s "
                             f"OR to_char({end_col}, 'YYYY-MM') = %s)")
            params += [period_month, period_month]
        sql = queries[pillar] + period_filter + " ORDER BY created_at DESC LIMIT 1"
        with psycopg.connect(normalize_database_url(url)) as conn:
            conn.execute(
                "SELECT set_config('app.current_tenant_id', %s, false)",
                (tenant_uuid,))
            row = conn.execute(sql, params).fetchone()
            if row is None:
                return None
            run_id = str(row[0])
            findings = self._pg_findings(conn, pillar, run_id)
        period_start = row[1].isoformat() if row[1] else None
        period_end = row[2].isoformat() if row[2] else None
        stored_at = row[-1].isoformat() if row[-1] else None
        if pillar == "marketplace":
            result = {
                "audit_run_id": run_id,
                "reconcile": {"total_leakage_idr": str(row[4]),
                              "findings": findings},
                "report": {"executive_metrics_locked": {
                    "total_leakage_idr": str(row[4])}},
                "completeness": {
                    "completeness_status": "PARTIAL_PG_SUMMARY",
                    "missing_datasets": ["omzet_idr", "net_profit_idr"],
                    "note": "ringkasan PostgreSQL audit_runs tidak menyimpan "
                            "omzet/laba; nilai snapshot 0 berarti tidak "
                            "tersedia, bukan nol terukur"},
            }
        elif pillar == "finance":
            result = {
                "audit_run_id": run_id,
                "total_direct_leakage_idr": str(row[3]),
                "executive_metrics_locked": {
                    "total_direct_leakage_idr": str(row[3]),
                    "overdue_ar_idr": str(row[4])},
                "findings": findings,
                "completeness": {
                    "completeness_status": "PARTIAL_PG_SUMMARY",
                    "missing_datasets": ["expected_inflow_idr",
                                         "actual_bank_inflow_idr"],
                    "note": "ringkasan PostgreSQL finance_audit_runs tidak "
                            "menyimpan inflow; 0 berarti tidak tersedia"},
            }
        else:
            result = {
                "audit_run_id": run_id,
                "total_direct_leakage_idr": str(row[3]),
                "dead_stock_capital_idr": str(row[4]),
                "stockout_revenue_risk_idr": str(row[5]),
                "findings": findings,
                "completeness": {
                    "completeness_status": "PARTIAL_PG_SUMMARY",
                    "missing_datasets": ["total_inventory_value_idr"],
                    "note": "ringkasan PostgreSQL inventory_audit_runs tidak "
                            "menyimpan nilai inventaris; 0 berarti tidak tersedia"},
            }
        return {"pillar": pillar, "audit_run_id": run_id, "result": result,
                "period_start": period_start, "period_end": period_end,
                "stored_at": stored_at,
                "source": f"PostgreSQL audit {pillar} (DATABASE_URL, RLS)"}

    @staticmethod
    def _pg_findings(conn, pillar: str, run_id: str) -> list[dict]:
        if pillar == "marketplace":
            rows = conn.execute(
                "SELECT order_sn, finding_category, variance_amount "
                "FROM leakage_findings WHERE audit_run_id = %s "
                "ORDER BY ABS(variance_amount) DESC LIMIT 50",
                (run_id,)).fetchall()
            return [{"order_sn": r[0], "category": r[1],
                     "variance_idr": str(r[2])} for r in rows]
        if pillar == "finance":
            rows = conn.execute(
                "SELECT category, detected_amount, description, reference_data "
                "FROM finance_findings WHERE audit_run_id = %s "
                "ORDER BY detected_amount DESC LIMIT 50", (run_id,)).fetchall()
            return [{"category": r[0], "detected_amount_idr": str(r[1]),
                     "description": r[2],
                     "reference_data": r[3] if isinstance(r[3], dict) else {}}
                    for r in rows]
        rows = conn.execute(
            "SELECT sku_code, category, leakage_amount_idr, ref_tracking_number, "
            "ref_order_sn, sla_deadline_date FROM inventory_findings "
            "WHERE audit_run_id = %s ORDER BY leakage_amount_idr DESC LIMIT 50",
            (run_id,)).fetchall()
        return [{"sku_code": r[0], "category": r[1],
                 "leakage_amount_idr": str(r[2]),
                 "ref_tracking_number": r[3], "ref_order_sn": r[4],
                 "sla_deadline_date": r[5].isoformat() if r[5] else None}
                for r in rows]

    def read_all(self, tenant_id: str,
                 period_month: str | None = None) -> dict[str, dict | None]:
        runs: dict[str, dict | None] = {}
        for pillar in PILLARS:
            file_run = self.latest_run(pillar, tenant_id, period_month)
            pg_run = self._pg_latest_run(pillar, tenant_id, period_month)
            if pg_run is None:
                runs[pillar] = file_run
            elif file_run is None:
                runs[pillar] = pg_run
            else:
                runs[pillar] = max(
                    (file_run, pg_run),
                    key=lambda r: r.get("stored_at") or "")
        return runs


def _run_period(result: dict) -> tuple[str | None, str | None]:
    provenance = result.get("provenance") or {}
    start = (provenance.get("audit_period_start") or result.get("period_start")
             or result.get("audit_period_start"))
    end = (provenance.get("audit_period_end") or result.get("period_end")
           or result.get("audit_period_end"))
    return (str(start) if start else None, str(end) if end else None)


def _period_label(run: dict) -> str:
    if run["period_start"] and run["period_end"]:
        return f"{run['period_start']}..{run['period_end']}"
    return run["period_end"] or run["period_start"] or ""


# --- pemetaan hasil audit pilar -> snapshot + tindakan -----------------------
def _marketplace(run: dict) -> tuple[MarketplaceSnapshot, list[UrgentActionItem]]:
    result = run["result"]
    pnl = (result.get("pnl") or {}).get("summary_pnl") or {}
    rec = result.get("reconcile") or {}
    locked = (result.get("report") or {}).get("executive_metrics_locked") or {}
    snapshot = MarketplaceSnapshot(
        run_id=str(run["audit_run_id"]),
        period_label=_period_label(run),
        omzet_idr=_dec(pnl.get("omzet_idr", locked.get("total_omzet_idr"))),
        net_profit_idr=_dec(pnl.get("net_profit_idr", locked.get("total_net_profit_idr"))),
        recoverable_leakage_idr=_dec(rec.get("total_leakage_idr", locked.get("total_leakage_idr"))),
        top_leakage_category=str(locked.get("top_leakage_category") or ""),
        quarantined_sku_count=int(
            (result.get("completeness") or {}).get("quarantined_sku_count") or 0),
    )
    actions = []
    for finding in rec.get("findings") or []:
        category = str(finding.get("category") or "MARKETPLACE_FINDING")
        order_sn = str(finding.get("order_sn") or "")
        actions.append(UrgentActionItem(
            domain="MARKETPLACE", category=category,
            title=f"{category} order {order_sn}".strip(),
            impact_idr=_dec(finding.get("variance_idr")),
            sla_days_left=None,
            recommended_action="Tinjau temuan dan ajukan klaim dispute ke marketplace bila terbukti.",
            canonical_incident_key=order_sn,
        ))
    return snapshot, actions


def _finance(run: dict) -> tuple[FinanceSnapshot, list[UrgentActionItem]]:
    result = run["result"]
    locked = result.get("executive_metrics_locked") or {}
    snapshot = FinanceSnapshot(
        run_id=str(run["audit_run_id"]),
        period_label=_period_label(run),
        expected_inflow_idr=_dec(locked.get("expected_inflow_idr")),
        actual_bank_inflow_idr=_dec(locked.get("actual_bank_inflow_idr")),
        direct_leakage_idr=_dec(result.get("total_direct_leakage_idr",
                                           locked.get("total_direct_leakage_idr"))),
        overdue_ar_idr=_dec(locked.get("overdue_ar_idr")),
    )
    actions = []
    for finding in result.get("findings") or []:
        category = str(finding.get("category") or "FINANCE_FINDING")
        reference = finding.get("reference_data") or {}
        days_overdue = reference.get("days_overdue")
        actions.append(UrgentActionItem(
            domain="FINANCE", category=category,
            title=str(finding.get("description") or category),
            impact_idr=_dec(finding.get("detected_amount_idr")),
            # Piutang yang sudah lewat jatuh tempo: SLA tersisa 0 hari.
            sla_days_left=0 if isinstance(days_overdue, int) and days_overdue > 0 else None,
            recommended_action="Tinjau temuan kas dan tindak lanjuti pihak terkait sesudah persetujuan manusia.",
            canonical_incident_key=str(
                reference.get("invoice_no") or reference.get("batch_ref") or ""),
        ))
    return snapshot, actions


def _inventory(run: dict) -> tuple[InventorySnapshot, list[UrgentActionItem]]:
    result = run["result"]
    locked = result.get("executive_metrics_locked") or {}
    snapshot = InventorySnapshot(
        run_id=str(run["audit_run_id"]),
        period_label=_period_label(run),
        inventory_value_idr=_dec(result.get("total_inventory_value_idr",
                                            locked.get("total_inventory_value_idr"))),
        direct_leakage_idr=_dec(result.get("total_direct_leakage_idr",
                                           locked.get("total_leakage_idr"))),
        dead_stock_idr=_dec(result.get("dead_stock_capital_idr",
                                       locked.get("dead_stock_idr"))),
        stockout_revenue_risk_idr=_dec(result.get("stockout_revenue_risk_idr",
                                                  locked.get("stockout_risk_idr"))),
    )
    period_end = None
    if run["period_end"]:
        try:
            period_end = date.fromisoformat(run["period_end"])
        except ValueError:
            period_end = None
    actions = []
    for finding in result.get("findings") or []:
        category = str(finding.get("category") or "INVENTORY_FINDING")
        sku = str(finding.get("sku_code") or "")
        sla_days_left = None
        deadline_raw = finding.get("sla_deadline_date")
        if deadline_raw and period_end is not None:
            try:
                sla_days_left = (date.fromisoformat(str(deadline_raw)) - period_end).days
            except ValueError:
                sla_days_left = None
        actions.append(UrgentActionItem(
            domain="INVENTORY", category=category,
            title=f"{category} SKU {sku}".strip(),
            impact_idr=_dec(finding.get("leakage_amount_idr")),
            sla_days_left=sla_days_left,
            recommended_action="Tinjau temuan gudang/ekspedisi dan ajukan klaim bila terbukti.",
            canonical_incident_key=str(
                finding.get("ref_tracking_number") or finding.get("ref_order_sn") or ""),
        ))
    return snapshot, actions


_MAPPERS = {"marketplace": _marketplace, "finance": _finance, "inventory": _inventory}


def build_state_from_runs(tenant_id: str, runs: dict[str, dict | None],
                          business_name: str) -> tuple[TenantPulseState, dict]:
    """Susun TenantPulseState + status/provenance jujur per pilar.

    Pilar tanpa run tidak menyumbang angka: snapshot-nya None dan status
    ``MISSING`` dinyatakan eksplisit. Overlap lintas domain dideteksi hanya
    dari dasar data nyata (periode audit yang beririsan dan/atau
    canonical_incident_key yang sama antar pilar) dan ditandai di
    provenance; angka deduksi tidak dikarang — total tetap jumlah apa
    adanya dengan peringatan overlap bila terdeteksi.
    """
    state = TenantPulseState(tenant_id=tenant_id, business_name=business_name)
    pillar_status: dict[str, dict] = {}
    for pillar in PILLARS:
        run = runs.get(pillar)
        if run is None:
            pillar_status[pillar] = {
                "status": "MISSING",
                "detail": "belum ada audit run persisten untuk tenant ini; "
                          "jalankan ingest+reconcile pilar tersebut dulu",
            }
            continue
        snapshot, actions = _MAPPERS[pillar](run)
        setattr(state, pillar, snapshot)
        state.actions.extend(actions)
        completeness = run["result"].get("completeness") or {}
        pillar_status[pillar] = {
            "status": "AVAILABLE",
            "audit_run_id": str(run["audit_run_id"]),
            "period_start": run["period_start"],
            "period_end": run["period_end"],
            "stored_at": run["stored_at"],
            "source": run["source"],
            "completeness_status": completeness.get("completeness_status"),
            "missing_datasets": completeness.get("missing_datasets", []),
        }
    available = [p for p in PILLARS if pillar_status[p]["status"] == "AVAILABLE"]
    completeness = {
        "completeness_status": (
            "COMPLETE" if len(available) == len(PILLARS)
            else "PARTIAL" if available else "EMPTY"),
        "available_pillars": available,
        "missing_pillars": [p for p in PILLARS if p not in available],
        "scope": "ketersediaan audit run persisten terbaru per pilar untuk "
                 "tenant terautentikasi; pilar hilang tidak dianggap nol",
    }
    overlap = _detect_overlap(runs, state.actions)
    provenance = {
        "pillars": pillar_status,
        "cross_domain_overlap": overlap["note"],
        "cross_domain_overlap_detail": overlap,
    }
    return state, {"completeness": completeness, "provenance": provenance}


def _detect_overlap(runs: dict, actions: list) -> dict:
    """Deteksi overlap dari periode beririsan + kunci insiden sama.

    Ini penanda risiko hitung-ganda, bukan deduksi: tidak ada angka yang
    dikurangi karena hasil persisten tidak membuktikan dua temuan adalah
    kerugian yang sama.
    """
    periods = {}
    for pillar in PILLARS:
        run = runs.get(pillar)
        if run and run.get("period_start") and run.get("period_end"):
            periods[pillar] = (run["period_start"], run["period_end"])
    overlapping_periods = []
    pillars = sorted(periods)
    for i, a in enumerate(pillars):
        for b in pillars[i + 1:]:
            if periods[a][0] <= periods[b][1] and periods[b][0] <= periods[a][1]:
                overlapping_periods.append([a, b])
    keys: dict[str, set] = {}
    for action in actions:
        key = (action.canonical_incident_key or "").strip()
        if key:
            keys.setdefault(key, set()).add(action.domain)
    shared_keys = sorted(k for k, domains in keys.items() if len(domains) > 1)
    detected = bool(overlapping_periods or shared_keys)
    if shared_keys:
        note = ("overlap terdeteksi: canonical_incident_key sama antar pilar "
                f"({', '.join(shared_keys[:5])}); total dapat mengandung "
                "hitung ganda dan TIDAK dideduksi otomatis — tinjau manual "
                "sebelum memakai total sebagai kerugian unik")
    elif overlapping_periods:
        pairs = ", ".join(f"{a}+{b}" for a, b in overlapping_periods)
        note = (f"periode audit beririsan antar pilar ({pairs}); overlap "
                "kerugian mungkin tetapi tidak terbukti dari kunci insiden, "
                "jadi tidak ada deduksi yang dikarang")
    else:
        note = ("tidak ada overlap terdeteksi dari periode/kunci insiden "
                "hasil persisten; tidak ada deduksi yang dikarang")
    return {
        "overlap_detected": detected,
        "basis": "periode audit beririsan dan/atau canonical_incident_key "
                 "sama antar pilar dari hasil persisten tenant ini",
        "overlapping_period_pairs": overlapping_periods,
        "shared_incident_keys": shared_keys,
        "deduction_applied": False,
        "note": note,
    }
