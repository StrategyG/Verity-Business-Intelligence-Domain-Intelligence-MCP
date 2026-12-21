from decimal import Decimal
import hashlib
import json

from verity_dot_os.core.security import (
    EvidenceGuardV2,
    HallucinationError,
    HardCapUsageMeter,
    TransportHeaderAuth,
    assert_zero_secret_in_args,
    current_tenant,
    fmt_idr,
    r2,
    tenant_context,
)
from verity_dot_os.platform.what_if_simulator import ProfitBaseline, run_what_if_simulation


class VerityDotGatewayV3:
    """LEGACY pustaka gateway 3 tool atas snapshot tenant yang disuntik
    pemanggil. Pulse/queue duplikat Executive Gateway existing (8030,
    membaca audit persisten pilar); server Dot-OS (8080) hanya mengekspos
    what-if briefing dari baseline eksplisit pemanggil, bukan snapshot
    karangan."""

    EXPOSED_TOOLS = (
        "get_executive_business_pulse",
        "get_urgent_action_queue",
        "run_what_if_and_voice_briefing",
    )

    def __init__(self, auth: TransportHeaderAuth, tenant_data: dict[str, dict], meters: dict[str, HardCapUsageMeter]):
        self.auth = auth
        self._data = tenant_data
        self._meters = meters

    def call_tool(self, headers: dict[str, str], tool_name: str, arguments: dict | None = None) -> dict:
        args = arguments or {}
        assert_zero_secret_in_args(args)
        if tool_name not in self.EXPOSED_TOOLS:
            raise ValueError(f"ERR_TOOL_NOT_EXPOSED: Tool '{tool_name}' tidak tersedia pada Dot Gateway v0.3.")

        tid = self.auth.authenticate(headers)
        with tenant_context(tid):
            active_tid = current_tenant()
            if active_tid in self._meters:
                self._meters[active_tid].consume(1)
            snap = self._data.get(active_tid)
            if snap is None:
                raise ValueError("ERR_NOT_FOUND: snapshot tenant tidak tersedia pada gateway legacy.")

            if tool_name == "get_executive_business_pulse":
                return {
                    "tenant_scope": "ISOLATED_VIA_HEADER",
                    "business_name": snap["business_name"],
                    "executive_metrics_locked": snap["pulse_metrics"],
                    "evidence_bundle_hash": hashlib.sha256(
                        json.dumps(snap["pulse_metrics"], sort_keys=True).encode("utf-8")
                    ).hexdigest(),
                }

            if tool_name == "get_urgent_action_queue":
                actions = sorted(snap["urgent_actions"], key=lambda x: (x["sla_days_left"], -Decimal(x["impact_idr"])))
                return {"urgent_actions": actions, "count": len(actions)}

            # Tool 3: run_what_if_and_voice_briefing (Verified by EvidenceGuardV2)
            baseline: ProfitBaseline = snap["baseline"]
            for _k in ("delta_admin_fee_rate", "delta_voucher_rate"):
                if isinstance(args.get(_k), (float, bool)):
                    raise ValueError(f"ERR_VALIDATION_FAILED: {_k} harus string desimal, bukan float.")
            sim = run_what_if_simulation(
                baseline=baseline,
                delta_admin_fee_rate=Decimal(str(args.get("delta_admin_fee_rate", "0"))),
                delta_voucher_rate=Decimal(str(args.get("delta_voucher_rate", "0"))),
            )
            locked = {
                "baseline_net_profit_idr": sim["baseline"]["net_profit_idr"],
                "projected_net_profit_idr": sim["scenario_a_same_volume"]["projected_net_profit_idr"],
                "profit_delta_pct": sim["scenario_a_same_volume"]["profit_delta_pct"],
                "required_gmv_idr": sim["scenario_b_break_even_profit"]["required_gmv_idr"],
                "required_volume_lift_pct": sim["scenario_b_break_even_profit"]["required_volume_lift_pct"],
            }
            fallback = (
                f"Briefing {snap['business_name']} [RULE: dot_whatif_v0_3]. "
                f"Laba bersih baseline {fmt_idr(Decimal(locked['baseline_net_profit_idr']))} "
                f"turun menjadi {fmt_idr(Decimal(locked['projected_net_profit_idr']))} "
                f"({locked['profit_delta_pct']}%). Untuk mempertahankan laba baseline, dibutuhkan omzet "
                f"{fmt_idr(Decimal(locked['required_gmv_idr']))} (+{locked['required_volume_lift_pct']}%)."
            )
            draft = args.get("draft_voice_script") or fallback
            EvidenceGuardV2.assert_zero_pii(draft)
            used_fallback = False
            try:
                EvidenceGuardV2.verify_numbers(draft, locked)
                safe_script = draft
            except HallucinationError:
                used_fallback = True
                safe_script = fallback

            return {
                "simulation": sim,
                "executive_metrics_locked": locked,
                "voice_briefing_60s": safe_script,
                "used_fallback": used_fallback,
            }
