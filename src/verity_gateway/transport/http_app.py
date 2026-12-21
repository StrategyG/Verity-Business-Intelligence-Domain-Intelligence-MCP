"""Legacy FastAPI Gateway (JSON-RPC manual) — dipertahankan terdokumentasi.

Jalur utama Gateway adalah server MCP resmi FastMCP
(``verity_gateway.mcp_server.server``: streamable-http/stdio, auth header,
ProductionGuard). Modul ini hanya kompatibilitas untuk pemanggil lama
``POST /mcp`` JSON-RPC manual dan ``POST /mcp/v1/call``, di atas service
dan authenticator yang sama; tidak ada entrypoint deploy untuknya.
"""
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from verity import __version__ as VERITY_VERSION
from verity.api.auth import UnauthorizedTenantError
from verity_gateway.core.guard_and_meter import HardCapExceededError
from verity_gateway.transport.mcp_gateway import ExecutiveGatewayService

UnauthorizedGatewayError = UnauthorizedTenantError


class ToolCallRequest(BaseModel):
    tool_name: str
    arguments: dict = {}


def create_gateway_app(service: ExecutiveGatewayService) -> FastAPI:
    app = FastAPI(
        title="Verity Unified Executive Briefing MCP Gateway",
        version=VERITY_VERSION,
        description="Remote MCP Streamable HTTP (JSON-RPC 2.0) Gateway — Header Auth Only",
    )

    @app.get("/health")
    async def health():
        return {"status": "ok", "version": VERITY_VERSION, "protocol": "mcp-jsonrpc-2.0", "auth": "http-header-only"}

    @app.post("/mcp")
    async def mcp_jsonrpc_endpoint(request: Request):
        body = await request.json()
        try:
            return service.handle_jsonrpc_request(dict(request.headers), body)
        except UnauthorizedGatewayError as exc:
            raise HTTPException(status_code=401, detail={"error_code": exc.code, "message": str(exc)})
        except HardCapExceededError as exc:
            raise HTTPException(status_code=429, detail={"error_code": exc.code, "message": str(exc)})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"error_code": "ERR_VALIDATION_FAILED", "message": str(exc)})

    @app.post("/mcp/v1/call")
    async def legacy_rest_call(payload: ToolCallRequest, request: Request):
        try:
            return service.dispatch_remote_mcp_call(
                headers=dict(request.headers),
                tool_name=payload.tool_name,
                arguments=payload.arguments,
            )
        except UnauthorizedGatewayError as exc:
            raise HTTPException(status_code=401, detail={"error_code": exc.code, "message": str(exc)})
        except HardCapExceededError as exc:
            raise HTTPException(status_code=429, detail={"error_code": exc.code, "message": str(exc)})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"error_code": "ERR_VALIDATION_FAILED", "message": str(exc)})

    return app
