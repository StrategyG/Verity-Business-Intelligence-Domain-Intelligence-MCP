"""LEGACY handler JSON-RPC manual Dot-OS (bukan jalur utama).

Jalur utama adalah server FastMCP ``verity_dot_os.mcp_server.server``
(port 8080, authenticator bersama, ProductionGuard). Handler manual ini
dipertahankan terdokumentasi untuk 3 tool gateway legacy atas snapshot
suntikan, dengan auth header wajib SEBELUM initialize/tools/list (draf
zip membiarkan lifecycle tanpa auth — dikoreksi), origin allowlist,
body limit, hard-cap pustaka, dan blokir argumen rahasia.

Implements JSON-RPC 2.0 lifecycle (`initialize`, `notifications/initialized` -> HTTP 202,
`ping`, `tools/list` exposing strictly 3 executive read-only tools, `tools/call`) with:
- Header-only authentication (`Authorization: Bearer` / `X-API-Key`) via ContextVar
- Production fail-closed guard (`APP_ENV=production` rejects empty/demo API keys)
- Strict Origin allowlist enforcement (HTTP 403)
- Request body size limit enforcement (HTTP 413)
- Hard-Cap usage metering enforcement (HTTP 429 `ERR_HARD_CAP_EXCEEDED`)
- Zero Secret in tool arguments (`-32602` Invalid params)
"""
from dataclasses import dataclass
import json
import os

from verity_dot_os.core.security import (
    HardCapError,
    SecurityValidationError,
    TransportHeaderAuth,
    UnauthorizedError,
    hash_secret,
)
from verity_dot_os.gateway.dot_gateway import VerityDotGatewayV3

PROTOCOL_VERSION = "2025-03-26"
from verity import __version__ as _VERITY_VERSION

SERVER_INFO = {"name": "verity-dot-os-gateway-legacy", "version": _VERITY_VERSION}

TOOL_SCHEMAS = [
    {
        "name": "get_executive_business_pulse",
        "description": (
            "Mengambil ringkasan kesehatan bisnis eksekutif lintas pilar terisolasi "
            "(Zero-Float Decimal + EvidenceGuardV2 hash). Autentikasi murni via HTTP Header."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "get_urgent_action_queue",
        "description": (
            "Mengambil antrean aksi prioritas direksi yang diurutkan berdasarkan SLA "
            "terpendek dan dampak kas Rupiah terbesar."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "run_what_if_and_voice_briefing",
        "description": (
            "Menjalankan simulasi What-If deterministik Decimal dan memvalidasi naskah "
            "voice briefing 60 detik melalui EvidenceGuardV2 (deviasi Rp0, 0 PII)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "delta_admin_fee_rate": {
                    "type": "string",
                    "description": "Kenaikan rasio biaya admin desimal (contoh: '0.015' untuk +1.5%).",
                },
                "delta_voucher_rate": {
                    "type": "string",
                    "description": "Kenaikan rasio voucher seller desimal (contoh: '0.05' untuk +5%).",
                },
                "draft_voice_script": {
                    "type": "string",
                    "description": "Opsional: draf naskah suara untuk diverifikasi EvidenceGuardV2.",
                },
            },
            "additionalProperties": False,
        },
    },
]


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    body: dict | None
    headers: dict[str, str]


class DotOSRemoteMCPHandler:
    """Framework-agnostic Remote MCP Streamable HTTP POST /mcp handler."""

    def __init__(
        self,
        gateway: VerityDotGatewayV3,
        allowed_origins: set[str] | None = None,
        max_body_bytes: int = 1_048_576,
        app_env: str | None = None,
    ) -> None:
        self.gateway = gateway
        self.allowed_origins = allowed_origins or {
            "https://claude.ai",
            "https://chatgpt.com",
            "https://gemini.google.com",
            "http://localhost",
        }
        self.max_body_bytes = max_body_bytes
        self.app_env = (app_env or os.getenv("APP_ENV", "development")).lower()
        if self.app_env == "production":
            self._enforce_production_fail_closed(gateway.auth)

    @staticmethod
    def _enforce_production_fail_closed(auth: TransportHeaderAuth) -> None:
        hashed = getattr(auth, "_hashed", {})
        if not hashed:
            raise RuntimeError(
                "ERR_PROD_AUTH_MISCONFIGURED: APP_ENV=production mewajibkan API key tenant terdaftar."
            )
        forbidden_demo_hashes = {
            hash_secret(k)
            for k in ("demo_local_key", "dev_local_key", "demo", "dev", "test_key", "verity_demo_key")
        }
        if any(h in forbidden_demo_hashes for h in hashed):
            raise RuntimeError(
                "ERR_PROD_DEMO_KEY_FORBIDDEN: API key demo/dev dilarang saat APP_ENV=production."
            )

    def handle_post_mcp(self, headers: dict[str, str], raw_body: bytes) -> HttpResponse:
        norm_headers = {k.lower(): v for k, v in headers.items()}

        # 1. Origin Allowlist Check -> HTTP 403
        origin = norm_headers.get("origin")
        if origin and origin not in self.allowed_origins:
            return HttpResponse(
                status_code=403,
                body={"error": "ERR_ORIGIN_FORBIDDEN", "message": f"Origin '{origin}' tidak diizinkan."},
                headers={"Content-Type": "application/json"},
            )

        # 2. Body Size Limit -> HTTP 413
        if len(raw_body) > self.max_body_bytes:
            return HttpResponse(
                status_code=413,
                body={"error": "ERR_PAYLOAD_TOO_LARGE", "message": "Ukuran payload melebihi batas maksimum."},
                headers={"Content-Type": "application/json"},
            )

        # 3. Parse JSON-RPC 2.0 Envelope
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return HttpResponse(
                status_code=400,
                body={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                headers={"Content-Type": "application/json"},
            )

        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        # 4. Auth wajib sebelum lifecycle apa pun (initialize/tools/list
        #    termasuk): 401 tanpa header valid, sama seperti server utama.
        try:
            self.gateway.auth.authenticate(headers)
        except (UnauthorizedError, PermissionError) as exc:
            return HttpResponse(
                status_code=401,
                body={"jsonrpc": "2.0", "id": req_id,
                      "error": {"code": -32001, "message": str(exc)}},
                headers={"Content-Type": "application/json"},
            )

        # 5. Lifecycle Methods (no tenant billing consumed)
        if method == "initialize":
            return HttpResponse(
                status_code=200,
                body={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": SERVER_INFO,
                    },
                },
                headers={"Content-Type": "application/json"},
            )

        if method == "notifications/initialized":
            return HttpResponse(status_code=202, body=None, headers={})

        if method == "ping":
            return HttpResponse(
                status_code=200,
                body={"jsonrpc": "2.0", "id": req_id, "result": {}},
                headers={"Content-Type": "application/json"},
            )

        if method == "tools/list":
            return HttpResponse(
                status_code=200,
                body={"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SCHEMAS}},
                headers={"Content-Type": "application/json"},
            )

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            try:
                result = self.gateway.call_tool(headers=headers, tool_name=tool_name, arguments=arguments)
                return HttpResponse(
                    status_code=200,
                    body={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                            "structuredContent": result,
                            "isError": False,
                        },
                    },
                    headers={"Content-Type": "application/json"},
                )
            except SecurityValidationError as exc:
                return HttpResponse(
                    status_code=200,
                    body={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": str(exc)},
                    },
                    headers={"Content-Type": "application/json"},
                )
            except HardCapError as exc:
                return HttpResponse(
                    status_code=429,
                    body={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32029, "message": str(exc), "data": {"http_status": 429}},
                    },
                    headers={"Content-Type": "application/json"},
                )
            except (UnauthorizedError, PermissionError) as exc:
                return HttpResponse(
                    status_code=401,
                    body={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32001, "message": str(exc)},
                    },
                    headers={"Content-Type": "application/json"},
                )
            except ValueError as exc:
                return HttpResponse(
                    status_code=200,
                    body={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": str(exc)},
                    },
                    headers={"Content-Type": "application/json"},
                )

        return HttpResponse(
            status_code=200,
            body={
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            },
            headers={"Content-Type": "application/json"},
        )
