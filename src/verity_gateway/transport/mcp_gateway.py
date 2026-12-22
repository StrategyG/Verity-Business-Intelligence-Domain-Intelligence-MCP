"""Executive Gateway service: briefing lintas pilar dari data persisten nyata.

Kontrak modern setara tiga pilar: tenant terautentikasi di layer transport
(header Bearer/X-API-Key atau env stdio, authenticator yang sama dengan
pilar lain), data dibaca read-only dari audit run persisten Marketplace/
Finance/Inventory tenant tersebut (lihat
:mod:`verity_gateway.domain.pillar_reader`), bukan state injeksi manual.
Pilar yang belum punya audit dinyatakan PARTIAL/kosong jujur; angka tidak
dikarang dan narasi hanya dari metrik terkunci (EvidenceGuard).

Jalur lama JSON-RPC manual (``handle_jsonrpc_request`` /
``dispatch_remote_mcp_call`` + FastAPI ``http_app``) dipertahankan sebagai
legacy terdokumentasi di atas service yang sama; jalur utama adalah server
MCP resmi FastMCP di :mod:`verity_gateway.mcp_server.server`.
"""
import asyncio
import os
import re
from typing import Any, Optional

from verity import __version__ as VERITY_VERSION
from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.mcp_server.metering_state import (
    SharedHardCapExceededError, metering_state_from_env,
)
from verity.mcp_server.p0_common import FilePillarStore, partial_narrative_prefix, require_tenant
from verity_gateway.core.guard_and_meter import (
    EvidenceGuardV2,
    HardCapExceededError,
    PostGenerationValidationError,
    UsageMeter,
)
from verity_gateway.domain.aggregator import build_executive_pulse, rank_urgent_actions
from verity_gateway.domain.pillar_reader import PillarRunReader, build_state_from_runs

# Kompatibilitas nama error lama untuk pemanggil internal/test.
UnauthorizedGatewayError = UnauthorizedTenantError

_PERIOD_MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")

TOOL_DEFINITIONS = [
    {
        "name": "get_executive_business_pulse",
        "description": "Tarik ringkasan eksekutif lintas MCP #1 (Marketplace), #2 (Finance), & #3 (Inventory) dari audit run persisten terbaru tenant, dengan status kelengkapan/provenance jujur per pilar dan naskah briefing suara 60 detik.",
        "inputSchema": {
            "type": "object",
            "properties": {"period_month": {"type": "string", "description": "Opsional format YYYY-MM"}},
        },
    },
    {
        "name": "get_urgent_action_queue",
        "description": "Ambil daftar antrean tindakan mendesak Human-in-the-Loop dari temuan audit persisten ketiga pilar, terurut SLA kedaluwarsa <= 3 hari lalu dampak Rupiah terbesar.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "default": 5}},
        },
    },
    {
        "name": "verify_and_format_voice_briefing",
        "description": "Verifikasi naskah suara/teks buatan AI terhadap metrik terkunci pulse via EvidenceGuardV2.",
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
    """Handler tool Gateway; tenant sudah terautentikasi di layer transport.

    Read-only terhadap data pilar. Satu-satunya tulisan Gateway adalah
    cache pulse miliknya sendiri di namespace ``gateway`` bawah data dir
    (agar ``verify_and_format_voice_briefing`` tahan restart), tetap
    tenant-scoped.
    """

    def __init__(
        self,
        authenticator: ApiKeyAuthenticator,
        data_dir=None,
        environ=None,
        usage_meters: dict[str, UsageMeter] | None = None,
        business_name: str | None = None,
    ):
        env = os.environ if environ is None else environ
        self.auth = authenticator
        self.reader = PillarRunReader(data_dir=data_dir, environ=env)
        gateway_dir = env.get("VERITY_GATEWAY_DATA_DIR")
        self._pulse_store = FilePillarStore(
            "gateway", (), data_dir=gateway_dir or self.reader.data_dir, environ=env)
        self._meters = usage_meters if usage_meters is not None else {}
        # Backend metering bersama opsional; dict meter injeksi lama tetap
        # dihormati per tenant bila ada. Tanpa keduanya, metering Gateway
        # tetap opsional (tidak menagih) seperti sebelumnya.
        self._metering_backend = (
            metering_state_from_env("gateway", environ=env)
            if usage_meters is None else None)
        self.business_name = (
            business_name or env.get("VERITY_GATEWAY_BUSINESS_NAME")
            or "Tenant Verity")

    def _charge_meter(self, tenant_id: str) -> None:
        meter = self._meters.get(tenant_id)
        if meter is not None:
            meter.consume_call(1)
            return
        if self._metering_backend is not None:
            from datetime import datetime, timezone

            month = datetime.now(timezone.utc).strftime("%Y-%m")
            try:
                self._metering_backend.consume(tenant_id, month, 1)
            except SharedHardCapExceededError as exc:
                raise HardCapExceededError(str(exc)) from exc

    def _state(self, tenant_id: str, period_month: Optional[str] = None):
        if period_month is not None and not _PERIOD_MONTH_RE.match(str(period_month)):
            raise ValueError(
                "ERR_VALIDATION_FAILED: period_month harus format YYYY-MM.")
        runs = self.reader.read_all(tenant_id, period_month)
        return build_state_from_runs(tenant_id, runs, self.business_name)

    def get_executive_business_pulse(self, tenant_id: str,
                                     period_month: Optional[str] = None) -> dict:
        require_tenant(tenant_id)
        self._charge_meter(tenant_id)
        state, meta = self._state(tenant_id, period_month)
        pulse = build_executive_pulse(state)
        pulse["voice_briefing_60s"] = (
            partial_narrative_prefix(meta["completeness"])
            + pulse["voice_briefing_60s"])
        pulse["completeness_status"] = meta["completeness"]["completeness_status"]
        pulse["completeness"] = meta["completeness"]
        pulse["provenance"] = meta["provenance"]
        if period_month:
            pulse["period_month"] = period_month
        self._pulse_store.save_run(tenant_id, pulse, run_id=pulse["pulse_id"])
        return pulse

    def get_urgent_action_queue(self, tenant_id: str, limit: int = 5) -> dict:
        require_tenant(tenant_id)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 50:
            raise ValueError(
                "ERR_VALIDATION_FAILED: limit harus bilangan bulat 1..50.")
        self._charge_meter(tenant_id)
        state, meta = self._state(tenant_id)
        return {
            "tenant_id": tenant_id,
            "business_name": state.business_name,
            "actions": rank_urgent_actions(state.actions, limit=limit),
            "completeness_status": meta["completeness"]["completeness_status"],
            "completeness": meta["completeness"],
            "provenance": meta["provenance"],
        }

    def verify_and_format_voice_briefing(self, tenant_id: str, draft_text: str,
                                         pulse_id: str) -> dict:
        require_tenant(tenant_id)
        self._charge_meter(tenant_id)
        pulse = self._pulse_store.get_run(tenant_id, pulse_id)
        if pulse is None or pulse.get("tenant_id") != tenant_id:
            raise UnauthorizedTenantError(
                "ERR_TENANT_UNAUTHORIZED: pulse_id tidak ditemukan untuk tenant ini.")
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

    # --- wrapper async: kerja sinkron di threadpool ---------------------------
    async def get_executive_business_pulse_async(self, tenant_id: str,
                                                 period_month: Optional[str] = None) -> dict:
        return await asyncio.to_thread(
            self.get_executive_business_pulse, tenant_id, period_month)

    async def get_urgent_action_queue_async(self, tenant_id: str, limit: int = 5) -> dict:
        return await asyncio.to_thread(self.get_urgent_action_queue, tenant_id, limit)

    async def verify_and_format_voice_briefing_async(self, tenant_id: str,
                                                     draft_text: str, pulse_id: str) -> dict:
        return await asyncio.to_thread(
            self.verify_and_format_voice_briefing, tenant_id, draft_text, pulse_id)

    # --- legacy JSON-RPC manual (terdokumentasi, di atas service sama) --------
    def dispatch_remote_mcp_call(self, headers: dict[str, str], tool_name: str,
                                 arguments: dict | None = None) -> dict:
        """Legacy: dispatch manual untuk http_app; jalur utama FastMCP."""
        arguments = arguments or {}
        if "api_key" in arguments or "tenant_id" in arguments:
            raise ValueError(
                "ERR_VALIDATION_FAILED: Jangan kirim api_key atau tenant_id di argumen tool; gunakan HTTP Header."
            )
        tenant_id = self.auth.authenticate_headers(headers)
        if tool_name == "get_executive_business_pulse":
            return self.get_executive_business_pulse(tenant_id, **arguments)
        if tool_name == "get_urgent_action_queue":
            return self.get_urgent_action_queue(tenant_id, **arguments)
        if tool_name == "verify_and_format_voice_briefing":
            return self.verify_and_format_voice_briefing(tenant_id, **arguments)
        raise ValueError(f"ERR_VALIDATION_FAILED: Tool '{tool_name}' tidak dikenali.")

    def handle_jsonrpc_request(self, headers: dict[str, str],
                               rpc_payload: dict[str, Any]) -> dict[str, Any]:
        """Legacy JSON-RPC 2.0 manual (initialize, tools/list, tools/call)."""
        req_id = rpc_payload.get("id")
        method = rpc_payload.get("method")
        params = rpc_payload.get("params") or {}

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
