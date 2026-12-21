"""Store PostgreSQL untuk laporan/state server MCP overlay (migrasi 0010).

Antarmuka sama dengan ``FilePillarStore`` untuk operasi yang dipakai overlay
(``save_run``/``get_run``/``get_state``/``save_state``) agar service tidak
berubah: tanpa ``DATABASE_URL`` tetap store berkas, dengan ``DATABASE_URL``
laporan/state masuk PostgreSQL tenant-scoped di bawah RLS
(``app.current_tenant_id`` diset per transaksi).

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
                 run_id: str | None = None) -> str:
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

    def save_state(self, tenant_id: str, state: dict) -> None:
        conn, tenant_uuid = self._connect(tenant_id)
        with conn:
            with conn.transaction():
                conn.execute(
                    "INSERT INTO overlay_tenant_state (tenant_id, namespace, state) "
                    "VALUES (%s, %s, %s::jsonb) "
                    "ON CONFLICT (tenant_id, namespace) DO UPDATE "
                    "SET state = EXCLUDED.state, updated_at = clock_timestamp()",
                    (tenant_uuid, self.namespace,
                     json.dumps(state, ensure_ascii=False, sort_keys=True)))

    def update_state(self, tenant_id: str, mutator) -> dict:
        # Baca-ubah-tulis; konkurensi antar-proses untuk state yang sama
        # tidak diserialisasi di sini (sama batasnya dengan store berkas
        # antar-proses) — dinyatakan jujur, bukan diklaim atomik.
        state = self.get_state(tenant_id)
        mutator(state)
        self.save_state(tenant_id, state)
        return state
