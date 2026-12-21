from datetime import date
import os
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse

from verity import __version__ as VERITY_VERSION
from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.db.lease_lock import LockConflictError
from verity.db.repositories import InMemoryAuditStore, PostgresAuditRepository
from verity.db.rls_session import build_async_session_factory
from verity.domain.decimal_math import parse_indonesian_number
from verity.ingest.pipeline_service import DEFAULT_FEE_RULES_PATH, DEFAULT_SCHEMA_PATH, run_end_to_end_report_audit
from verity.ingest.schema_validator import SchemaDriftError

app = FastAPI(
    title="Verity Business Intelligence API",
    version=VERITY_VERSION,
    description="Deterministic Marketplace Profit & Leakage Auditor",
)

WEB_UI_PATH = Path(__file__).resolve().parent / "web_ui.html"
DATABASE_URL = os.getenv("DATABASE_URL")
_PG_REPO = PostgresAuditRepository(build_async_session_factory(DATABASE_URL)) if DATABASE_URL else None
_AUTH = ApiKeyAuthenticator.from_env(pg_repo=_PG_REPO)
_FALLBACK_STORE = InMemoryAuditStore()


async def require_authenticated_tenant(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
    try:
        return await _AUTH.authenticate_async(x_api_key)
    except UnauthorizedTenantError as exc:
        raise HTTPException(status_code=401, detail={"error_code": exc.code, "message": str(exc)})


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "version": VERITY_VERSION,
        "engine": "deterministic-decimal",
        "persistence": "postgresql-rls-full" if _PG_REPO is not None else "in-memory-fallback",
    }


@app.get("/", response_class=HTMLResponse)
async def serve_web_ui():
    return HTMLResponse(content=WEB_UI_PATH.read_text(encoding="utf-8"))


@app.post("/api/v1/audit/run")
async def run_audit_endpoint(
    tenant_id: str = Depends(require_authenticated_tenant),
    audit_period_start: str = Form("2026-01-01"),
    audit_period_end: str = Form(...),
    store_ad_spend_idr: str = Form("0"),
    rounding_tolerance_idr: str = Form("100"),
    include_quarantined: bool = Form(False),
    orders_file: UploadFile = File(...),
    settlements_file: UploadFile = File(...),
    sku_cogs_file: UploadFile = File(...),
):
    db_rules = None
    if _PG_REPO is not None:
        loaded = await _PG_REPO.load_fee_rules_from_db("shopee_id")
        if loaded:
            db_rules = loaded

    try:
        res = run_end_to_end_report_audit(
            tenant_id=tenant_id,
            orders_bytes=await orders_file.read(),
            settlements_bytes=await settlements_file.read(),
            sku_cogs_bytes=await sku_cogs_file.read(),
            audit_period_end=date.fromisoformat(audit_period_end),
            store_ad_spend_idr=parse_indonesian_number(store_ad_spend_idr),
            rounding_tolerance_idr=parse_indonesian_number(rounding_tolerance_idr),
            include_quarantined=include_quarantined,
            schema_path=DEFAULT_SCHEMA_PATH,
            fee_rules_path=DEFAULT_FEE_RULES_PATH,
            fee_rules=db_rules,
            orders_filename=orders_file.filename or "orders.xlsx",
            settlements_filename=settlements_file.filename or "settlements.xlsx",
            cogs_filename=sku_cogs_file.filename or "sku_cogs.xlsx",
            include_domain_objects=(_PG_REPO is not None),
        )
    except SchemaDriftError as exc:
        raise HTTPException(status_code=422, detail=exc.to_dict())
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error_code": "ERR_VALIDATION_FAILED", "message": str(exc)})

    if _PG_REPO is not None:
        try:
            run_id = await _PG_REPO.persist_full_audit_transaction(
                tenant_id=tenant_id,
                actor_id=f"api_key:{tenant_id[:8]}",
                period_start=date.fromisoformat(audit_period_start),
                period_end=date.fromisoformat(audit_period_end),
                audit_payload=res,
            )
        except LockConflictError as exc:
            raise HTTPException(status_code=409, detail={"error_code": exc.code, "message": str(exc)})
        res.pop("_domain_objects", None)
    else:
        run_id = _FALLBACK_STORE.save_run(tenant_id, res)

    return {"audit_run_id": run_id, **res}


@app.get("/api/v1/audit/{audit_run_id}/dispute-csv", response_class=PlainTextResponse)
async def download_dispute_csv(
    audit_run_id: str,
    tenant_id: str = Depends(require_authenticated_tenant),
):
    if _PG_REPO is not None:
        csv_text = await _PG_REPO.get_dispute_csv(tenant_id, audit_run_id)
        if csv_text is None:
            raise HTTPException(status_code=404, detail={"error_code": "ERR_TENANT_UNAUTHORIZED"})
    else:
        run = _FALLBACK_STORE.get_run(tenant_id, audit_run_id)
        if run is None:
            raise HTTPException(status_code=403, detail={"error_code": "ERR_TENANT_UNAUTHORIZED"})
        csv_text = run["report"]["dispute_claim_csv"]

    return PlainTextResponse(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="verity_dispute_claim_{audit_run_id[:8]}.csv"'},
    )
