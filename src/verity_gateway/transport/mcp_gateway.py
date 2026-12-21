"""Unified Executive Briefing MCP Gateway (Header Auth + JSON-RPC 2.0 MCP Protocol Ready)."""

from verity import __version__ as VERITY_VERSION
from typing import Any, Optional

from verity_gateway.core.auth_context import (
    HeaderAuthenticator,
    UnauthorizedGatewayError,
    bound_tenant_context,
    get_current_tenant_id,
)
from verity_gateway.core.guard_and_meter import (
    EvidenceGuardV2,
    PostGenerationValidationError,
    UsageMeter,
)
from verity_gateway.domain.aggregator import TenantPulseState, build_executive_pulse, rank_urgent_actions

TOOL_DEFINITIONS = [
    {
        "name": "get_executive_business_pulse",
        "description": "Tarik ringkasan eksekutif lintas MCP #1 (Marketplace), #2 (Finance), & #3 (Inventory) dengan deduplikasi insiden dan naskah briefing suara 60 detik.",
        "inputSchema": {
            "type": "object",
            "properties": {"period_month": {"type": "string", "description": "Opsional format YYYY-MM"}},
        },
    },
    {
        "name": "get_urgent_action_queue",
        "description": "Ambil daftar antrean tindakan mendesak Human-in-the-Loop terurut SLA kedaluwarsa <= 3 hari lalu dampak Rupiah terbesar.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "default": 5}},
        },
    },
    {
        "name": "verify_and_format_voice_briefing",
        "description": "Verifikasi naskah suara/teks buatan AI terhadap metrik terkunci via EvidenceGuardV2.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "draft_text": {"type": "string"},
                "pulse_id": {"type": "string"},
            },
            "required": ["draft_text", "pulse_id"],
        },
    },
]


class ExecutiveGatewayService:
    def __init__(
        self,
        authenticator: HeaderAuthenticator,
        tenant_states: dict[str, TenantPulseState],
        usage_meters: dict[str, UsageMeter] | None = None,
    ):
        self.auth = authenticator
        self._states = tenant_states
        self._meters = usage_meters if usage_meters is not None else {}
        self._pulses: dict[str, dict] = {}

    def _charge_meter(self, tenant_id: str) -> None:
        meter = self._meters.get(tenant_id)
        if meter is not None:
            meter.consume_call(1)

    def get_executive_business_pulse(self, period_month: Optional[str] = None) -> dict:
        tenant_id = get_current_tenant_id()
        self._charge_meter(tenant_id)
        state = self._states.get(tenant_id)
        if state is None:
            raise UnauthorizedGatewayError("ERR_TENANT_UNAUTHORIZED: Data tenant tidak ditemukan.")
        pulse = build_executive_pulse(state)
        self._pulses[pulse["pulse_id"]] = pulse
        return pulse

    def get_urgent_action_queue(self, limit: int = 5) -> dict:
        tenant_id = get_current_tenant_id()
        self._charge_meter(tenant_id)
        state = self._states.get(tenant_id)
        if state is None:
            raise UnauthorizedGatewayError("ERR_TENANT_UNAUTHORIZED: Data tenant tidak ditemukan.")
        return {
            "tenant_id": tenant_id,
            "business_name": state.business_name,
            "actions": rank_urgent_actions(state.actions, limit=limit),
        }

    def verify_and_format_voice_briefing(self, draft_text: str, pulse_id: str) -> dict:
        tenant_id = get_current_tenant_id()
        self._charge_meter(tenant_id)
        pulse = self._pulses.get(pulse_id)
        if pulse is None or pulse["tenant_id"] != tenant_id:
            raise UnauthorizedGatewayError("ERR_TENANT_UNAUTHORIZED: pulse_id tidak ditemukan untuk tenant ini.")
        try:
            EvidenceGuardV2.verify_payload(draft_text, pulse["executive_metrics_locked"])
            return {"verified": True, "used_fallback": False, "safe_text": draft_text}
        except PostGenerationValidationError as exc:
            return {
                "verified": False,
                "used_fallback": True,
                "rejection_reason": str(exc),
                "safe_text": pulse["voice_briefing_60s"],
            }

    def dispatch_remote_mcp_call(self, headers: dict[str, str], tool_name: str, arguments: dict | None = None) -> dict:
        arguments = arguments or {}
        if "api_key" in arguments or "tenant_id" in arguments:
            raise ValueError(
                "ERR_VALIDATION_FAILED: Jangan kirim api_key atau tenant_id di argumen tool; gunakan HTTP Header."
            )
        tenant_id = self.auth.authenticate_headers(headers)
        with bound_tenant_context(tenant_id):
            if tool_name == "get_executive_business_pulse":
                return self.get_executive_business_pulse(**arguments)
            if tool_name == "get_urgent_action_queue":
                return self.get_urgent_action_queue(**arguments)
            if tool_name == "verify_and_format_voice_briefing":
                return self.verify_and_format_voice_briefing(**arguments)
            raise ValueError(f"ERR_VALIDATION_FAILED: Tool '{tool_name}' tidak dikenali.")

    def handle_jsonrpc_request(self, headers: dict[str, str], rpc_payload: dict[str, Any]) -> dict[str, Any]:
        """Standard MCP Streamable HTTP JSON-RPC 2.0 handler (initialize, tools/list, tools/call)."""
        req_id = rpc_payload.get("id")
        method = rpc_payload.get("method")
        params = rpc_payload.get("params") or {}

        # Authenticate on every MCP JSON-RPC transport call via HTTP Header
        self.auth.authenticate_headers(headers)

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": "verity-executive-gateway", "version": VERITY_VERSION},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}
        if method == "tools/call":
            tool_name = params.get("name", "")
            args = params.get("arguments") or {}
            res = self.dispatch_remote_mcp_call(headers, tool_name, args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "json", "json": res}], "isError": False},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
