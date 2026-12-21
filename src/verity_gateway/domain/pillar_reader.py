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
volume terpisah per pilar. Pembaca ini murni membaca: tidak membuat
direktori, tidak menulis, tidak mengubah data pilar. Run yang tenant-nya
tidak cocok dengan tenant terautentikasi selalu dilewati (isolasi tenant),
dan pilar tanpa run dinyatakan jujur ``MISSING`` — angka tidak dikarang.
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

    def read_all(self, tenant_id: str,
                 period_month: str | None = None) -> dict[str, dict | None]:
        return {pillar: self.latest_run(pillar, tenant_id, period_month)
                for pillar in PILLARS}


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
    ``MISSING`` dinyatakan eksplisit. Overlap lintas domain tidak dapat
    disimpulkan andal dari hasil persisten, jadi tidak ada deduksi yang
    dikarang — dinyatakan di provenance.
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
    provenance = {
        "pillars": pillar_status,
        "cross_domain_overlap": "tidak ada deduksi overlap yang dikarang: "
                                "hasil persisten tidak memuat kunci insiden "
                                "lintas pilar yang terverifikasi",
    }
    return state, {"completeness": completeness, "provenance": provenance}
