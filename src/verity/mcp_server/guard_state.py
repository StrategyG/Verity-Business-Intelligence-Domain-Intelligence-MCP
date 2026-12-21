"""Backend state ProductionGuard bersama antar-instance (opsional).

Default ProductionGuard adalah in-memory per proses. Untuk deploy
multi-instance, operator dapat memilih backend bersama:

- ``VERITY_GUARD_STATE_BACKEND=file`` + ``VERITY_GUARD_SHARED_STATE_DIR``:
  berkas JSON per pilar di direktori bersama, diserialisasi ``fcntl.flock``
  (satu host/volume bersama). Rate window, metrics, dan lease tool berat
  (dengan kedaluwarsa agar crash tidak mengunci selamanya) dibagi antar
  proses di host yang sama.
- ``VERITY_GUARD_STATE_BACKEND=postgres`` + ``DATABASE_URL``: tabel
  ``production_guard_*`` migrasi 0010; rate window dihitung dari event,
  metrics increment atomik, lease tool berat dengan kedaluwarsa.

Hanya hash tenant yang disimpan — bukan tenant_id mentah, API key, atau
payload. Metering pay-per-call pilar (Finance/Inventory/Gateway) TIDAK
dibagi backend ini; state-nya tetap per proses (dinyatakan jujur di README).
"""
from __future__ import annotations

import fcntl
import json
import os
import time
import uuid
from pathlib import Path

HEAVY_LEASE_TTL_SECONDS = 300.0


class FileGuardState:
    """State guard bersama satu host via berkas JSON + flock."""

    def __init__(self, pillar: str, state_dir: str | Path):
        self.pillar = pillar
        self._dir = Path(state_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._dir, 0o700)
        except OSError:
            pass
        self._path = self._dir / f"guard-{pillar}.json"
        self._lock_path = self._dir / f"guard-{pillar}.lock"

    def _transact(self, mutator):
        with open(self._lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    state = json.loads(self._path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    state = {}
                state.setdefault("windows", {})
                state.setdefault("metrics", {})
                state.setdefault("heavy", {})
                result = mutator(state)
                tmp = self._path.with_suffix(f".tmp-{uuid.uuid4().hex}")
                tmp.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, self._path)
                return result
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def check_rate(self, tenant_hash: str, limit: int, now: float):
        """None bila lolos; retry_after detik bila terlampaui."""
        def _mut(state):
            window = [t for t in state["windows"].get(tenant_hash, [])
                      if t > now - 60.0]
            if len(window) >= limit:
                state["windows"][tenant_hash] = window
                state["metrics"]["rate_limited_total"] = \
                    state["metrics"].get("rate_limited_total", 0) + 1
                return max(1, int(window[0] + 60.0 - now) + 1)
            window.append(now)
            state["windows"][tenant_hash] = window
            return None
        return self._transact(_mut)

    def bump(self, key: str, amount: int = 1) -> None:
        def _mut(state):
            state["metrics"][key] = state["metrics"].get(key, 0) + amount
        self._transact(_mut)

    def metrics(self) -> dict:
        def _mut(state):
            now = time.time()
            heavy = sum(1 for leases in state["heavy"].values()
                        for exp in leases.values() if exp > now)
            return {**state["metrics"], "heavy_active": heavy}
        return self._transact(_mut)

    def acquire_heavy(self, tenant_hash: str, limit: int):
        """Lease id bila lolos; None bila batas tercapai."""
        lease_id = uuid.uuid4().hex
        now = time.time()

        def _mut(state):
            leases = {lid: exp for lid, exp in
                      state["heavy"].get(tenant_hash, {}).items() if exp > now}
            if len(leases) >= limit:
                state["heavy"][tenant_hash] = leases
                state["metrics"]["concurrency_rejected_total"] = \
                    state["metrics"].get("concurrency_rejected_total", 0) + 1
                return None
            leases[lease_id] = now + HEAVY_LEASE_TTL_SECONDS
            state["heavy"][tenant_hash] = leases
            return lease_id
        return self._transact(_mut)

    def release_heavy(self, tenant_hash: str, lease_id: str) -> None:
        def _mut(state):
            leases = state["heavy"].get(tenant_hash, {})
            leases.pop(lease_id, None)
            state["heavy"][tenant_hash] = leases
        self._transact(_mut)


class PostgresGuardState:
    """State guard bersama via tabel production_guard_* (migrasi 0010)."""

    def __init__(self, pillar: str, database_url: str):
        from verity.db.overlay_store import normalize_database_url

        self.pillar = pillar
        self._url = normalize_database_url(database_url)

    def _conn(self):
        import psycopg

        return psycopg.connect(self._url)

    def check_rate(self, tenant_hash: str, limit: int, now: float):
        # now (monotonic proses) tidak dipakai: jendela memakai jam database
        # agar konsisten antar-instance.
        with self._conn() as conn:
            with conn.transaction():
                conn.execute(
                    "DELETE FROM production_guard_rate_events "
                    "WHERE pillar = %s AND tenant_hash = %s "
                    "AND occurred_at <= clock_timestamp() - interval '60 seconds'",
                    (self.pillar, tenant_hash))
                row = conn.execute(
                    "SELECT COUNT(*), MIN(occurred_at) FROM "
                    "production_guard_rate_events WHERE pillar = %s "
                    "AND tenant_hash = %s",
                    (self.pillar, tenant_hash)).fetchone()
                count = int(row[0])
                if count >= limit:
                    self._bump_conn(conn, "rate_limited_total", 1)
                    retry_row = conn.execute(
                        "SELECT GREATEST(1, CEIL(EXTRACT(EPOCH FROM "
                        "(%s + interval '60 seconds' - clock_timestamp()))))::int",
                        (row[1],)).fetchone()
                    return int(retry_row[0])
                conn.execute(
                    "INSERT INTO production_guard_rate_events "
                    "(pillar, tenant_hash) VALUES (%s, %s)",
                    (self.pillar, tenant_hash))
                return None

    def _bump_conn(self, conn, key: str, amount: int) -> None:
        conn.execute(
            "INSERT INTO production_guard_metrics (pillar, metric, value) "
            "VALUES (%s, %s, %s) ON CONFLICT (pillar, metric) "
            "DO UPDATE SET value = production_guard_metrics.value + EXCLUDED.value",
            (self.pillar, key, amount))

    def bump(self, key: str, amount: int = 1) -> None:
        with self._conn() as conn:
            with conn.transaction():
                self._bump_conn(conn, key, amount)

    def metrics(self) -> dict:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT metric, value FROM production_guard_metrics "
                "WHERE pillar = %s", (self.pillar,)).fetchall()
            heavy = conn.execute(
                "SELECT COUNT(*) FROM production_guard_heavy_leases "
                "WHERE pillar = %s AND expires_at > clock_timestamp()",
                (self.pillar,)).fetchone()[0]
        return {**{r[0]: int(r[1]) for r in rows}, "heavy_active": int(heavy)}

    def acquire_heavy(self, tenant_hash: str, limit: int):
        lease_id = str(uuid.uuid4())
        with self._conn() as conn:
            with conn.transaction():
                conn.execute(
                    "DELETE FROM production_guard_heavy_leases "
                    "WHERE pillar = %s AND expires_at <= clock_timestamp()",
                    (self.pillar,))
                # Serialisasi per (pilar, tenant) agar hitung+insert atomik.
                conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (f"guard-heavy:{self.pillar}:{tenant_hash}",))
                count = int(conn.execute(
                    "SELECT COUNT(*) FROM production_guard_heavy_leases "
                    "WHERE pillar = %s AND tenant_hash = %s "
                    "AND expires_at > clock_timestamp()",
                    (self.pillar, tenant_hash)).fetchone()[0])
                if count >= limit:
                    self._bump_conn(conn, "concurrency_rejected_total", 1)
                    return None
                conn.execute(
                    "INSERT INTO production_guard_heavy_leases "
                    "(pillar, tenant_hash, lease_id, expires_at) VALUES "
                    "(%s, %s, %s, clock_timestamp() + (%s || ' seconds')::interval)",
                    (self.pillar, tenant_hash, lease_id,
                     str(int(HEAVY_LEASE_TTL_SECONDS))))
                return lease_id

    def release_heavy(self, tenant_hash: str, lease_id: str) -> None:
        with self._conn() as conn:
            with conn.transaction():
                conn.execute(
                    "DELETE FROM production_guard_heavy_leases "
                    "WHERE pillar = %s AND lease_id = %s",
                    (self.pillar, lease_id))


def guard_state_from_env(pillar: str, environ=None):
    """Backend bersama dari env; None = in-memory per proses (default)."""
    env = os.environ if environ is None else environ
    backend = str(env.get("VERITY_GUARD_STATE_BACKEND") or "").strip().lower()
    if not backend or backend == "memory":
        return None
    if backend == "file":
        state_dir = env.get("VERITY_GUARD_SHARED_STATE_DIR")
        if not state_dir:
            raise SystemExit(
                "ERR_CONFIG: VERITY_GUARD_STATE_BACKEND=file mewajibkan "
                "VERITY_GUARD_SHARED_STATE_DIR.")
        return FileGuardState(pillar, state_dir)
    if backend == "postgres":
        url = env.get("DATABASE_URL")
        if not url:
            raise SystemExit(
                "ERR_CONFIG: VERITY_GUARD_STATE_BACKEND=postgres mewajibkan "
                "DATABASE_URL (dan migrasi 0010).")
        return PostgresGuardState(pillar, url)
    raise SystemExit(
        "ERR_CONFIG: VERITY_GUARD_STATE_BACKEND harus memory|file|postgres.")
