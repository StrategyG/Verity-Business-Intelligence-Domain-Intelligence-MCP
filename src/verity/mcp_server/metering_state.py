"""Backend metering pay-per-call bersama antar-instance (opsional).

Default metering Finance/Inventory/Gateway adalah in-memory per proses
(reset saat restart). Untuk deploy multi-instance, operator memilih:

- ``VERITY_METERING_STATE_BACKEND=file`` +
  ``VERITY_METERING_SHARED_STATE_DIR``: berkas JSON per pilar di direktori
  bersama, diserialisasi ``fcntl.flock`` (satu host/volume bersama).
- ``VERITY_METERING_STATE_BACKEND=postgres`` + ``DATABASE_URL``: tabel
  ``usage_metering_state`` migrasi 0011, serialisasi advisory lock per
  (pilar, tenant, bulan tagihan).

Hanya hash SHA-256 tenant yang disimpan — bukan tenant_id mentah, API key,
atau payload. Hard cap ditegakkan di dalam transaksi yang sama dengan
increment, jadi dua instance tidak bisa sama-sama lolos melewati cap.
Konfigurasi (free quota, harga, hard cap) yang pertama terdaftar untuk
satu (pilar, tenant, bulan) menang; ``register`` eksplisit memperbarui
konfigurasi tanpa menghapus pemakaian yang sudah tercatat.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import uuid
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

TWO_PLACES = Decimal("0.01")
DEFAULT_FREE_QUOTA = 500
DEFAULT_PRICE_IDR = Decimal("250.00")
DEFAULT_HARD_CAP_IDR = Decimal("500000.00")


class SharedHardCapExceededError(RuntimeError):
    code = "ERR_HARD_CAP_EXCEEDED"


@dataclass(frozen=True)
class MeterSnapshot:
    pillar: str
    billing_month: str
    calls_used: int
    billable_calls: int
    accrued_cost_idr: Decimal
    free_quota_calls: int
    price_per_call_idr: Decimal
    hard_cap_idr: Decimal


def tenant_hash(tenant_id: str) -> str:
    return hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()


def _money(value) -> Decimal:
    return Decimal(str(value)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def _snapshot(pillar: str, billing_month: str, row: dict) -> MeterSnapshot:
    calls = int(row["calls_used"])
    free = int(row["free_quota_calls"])
    price = _money(row["price_per_call_idr"])
    billable = max(0, calls - free)
    return MeterSnapshot(
        pillar=pillar, billing_month=billing_month, calls_used=calls,
        billable_calls=billable,
        accrued_cost_idr=_money(Decimal(billable) * price),
        free_quota_calls=free, price_per_call_idr=price,
        hard_cap_idr=_money(row["hard_cap_idr"]))


def _default_row(free_quota, price, hard_cap) -> dict:
    return {"calls_used": 0, "free_quota_calls": int(free_quota),
            "price_per_call_idr": str(_money(price)),
            "hard_cap_idr": str(_money(hard_cap))}


def _consume_row(pillar: str, billing_month: str, row: dict,
                 count: int) -> MeterSnapshot:
    if count <= 0:
        raise ValueError("count harus positif")
    projected = int(row["calls_used"]) + count
    billable = max(0, projected - int(row["free_quota_calls"]))
    cost = _money(Decimal(billable) * _money(row["price_per_call_idr"]))
    cap = _money(row["hard_cap_idr"])
    if cost > cap:
        raise SharedHardCapExceededError(
            f"ERR_HARD_CAP_EXCEEDED: Biaya pemakaian Rp{cost} melebihi "
            f"hard cap Rp{cap}.")
    row["calls_used"] = projected
    return _snapshot(pillar, billing_month, row)


class FileMeteringState:
    """Metering bersama satu host via berkas JSON + flock."""

    def __init__(self, pillar: str, state_dir: str | Path):
        self.pillar = pillar
        self._dir = Path(state_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._dir, 0o700)
        except OSError:
            pass
        self._path = self._dir / f"metering-{pillar}.json"
        self._lock_path = self._dir / f"metering-{pillar}.lock"

    def _transact(self, mutator):
        with open(self._lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    state = json.loads(self._path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    state = {}
                meters = state.setdefault("meters", {})
                result = mutator(meters)
                tmp = self._path.with_suffix(f".tmp-{uuid.uuid4().hex}")
                tmp.write_text(json.dumps(state, sort_keys=True),
                               encoding="utf-8")
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, self._path)
                return result
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _key(tenant_id: str, billing_month: str) -> str:
        return f"{tenant_hash(tenant_id)}:{billing_month}"

    def consume(self, tenant_id: str, billing_month: str, count: int = 1,
                free_quota: int = DEFAULT_FREE_QUOTA,
                price_per_call_idr: Decimal = DEFAULT_PRICE_IDR,
                hard_cap_idr: Decimal = DEFAULT_HARD_CAP_IDR) -> MeterSnapshot:
        def _mut(meters):
            row = meters.setdefault(
                self._key(tenant_id, billing_month),
                _default_row(free_quota, price_per_call_idr, hard_cap_idr))
            return _consume_row(self.pillar, billing_month, row, count)
        return self._transact(_mut)

    def register(self, tenant_id: str, billing_month: str,
                 free_quota: int = DEFAULT_FREE_QUOTA,
                 price_per_call_idr: Decimal = DEFAULT_PRICE_IDR,
                 hard_cap_idr: Decimal = DEFAULT_HARD_CAP_IDR,
                 initial_calls: int = 0) -> MeterSnapshot:
        def _mut(meters):
            row = meters.setdefault(
                self._key(tenant_id, billing_month),
                _default_row(free_quota, price_per_call_idr, hard_cap_idr))
            # Konfigurasi diperbarui, pemakaian tercatat tidak dihapus;
            # initial_calls (migrasi meter injeksi lama) hanya menaikkan.
            row["calls_used"] = max(int(row["calls_used"]), int(initial_calls))
            row["free_quota_calls"] = int(free_quota)
            row["price_per_call_idr"] = str(_money(price_per_call_idr))
            row["hard_cap_idr"] = str(_money(hard_cap_idr))
            return _snapshot(self.pillar, billing_month, row)
        return self._transact(_mut)

    def snapshot(self, tenant_id: str, billing_month: str,
                 free_quota: int = DEFAULT_FREE_QUOTA,
                 price_per_call_idr: Decimal = DEFAULT_PRICE_IDR,
                 hard_cap_idr: Decimal = DEFAULT_HARD_CAP_IDR) -> MeterSnapshot:
        def _mut(meters):
            row = meters.setdefault(
                self._key(tenant_id, billing_month),
                _default_row(free_quota, price_per_call_idr, hard_cap_idr))
            return _snapshot(self.pillar, billing_month, row)
        return self._transact(_mut)


class PostgresMeteringState:
    """Metering bersama via tabel usage_metering_state (migrasi 0011)."""

    def __init__(self, pillar: str, database_url: str):
        from verity.db.overlay_store import normalize_database_url

        self.pillar = pillar
        self._url = normalize_database_url(database_url)

    def _conn(self):
        import psycopg

        return psycopg.connect(self._url)

    def _locked_row(self, conn, tenant_id, billing_month,
                    free_quota, price, hard_cap) -> dict:
        th = tenant_hash(tenant_id)
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtext(%s))",
            (f"metering:{self.pillar}:{th}:{billing_month}",))
        conn.execute(
            "INSERT INTO usage_metering_state (pillar, tenant_hash, "
            "billing_month, calls_used, free_quota_calls, "
            "price_per_call_idr, hard_cap_idr) VALUES (%s,%s,%s,0,%s,%s,%s) "
            "ON CONFLICT (pillar, tenant_hash, billing_month) DO NOTHING",
            (self.pillar, th, billing_month, int(free_quota),
             _money(price), _money(hard_cap)))
        row = conn.execute(
            "SELECT calls_used, free_quota_calls, price_per_call_idr, "
            "hard_cap_idr FROM usage_metering_state WHERE pillar = %s "
            "AND tenant_hash = %s AND billing_month = %s FOR UPDATE",
            (self.pillar, th, billing_month)).fetchone()
        return {"calls_used": int(row[0]), "free_quota_calls": int(row[1]),
                "price_per_call_idr": str(row[2]),
                "hard_cap_idr": str(row[3])}

    def consume(self, tenant_id: str, billing_month: str, count: int = 1,
                free_quota: int = DEFAULT_FREE_QUOTA,
                price_per_call_idr: Decimal = DEFAULT_PRICE_IDR,
                hard_cap_idr: Decimal = DEFAULT_HARD_CAP_IDR) -> MeterSnapshot:
        with self._conn() as conn:
            with conn.transaction():
                row = self._locked_row(conn, tenant_id, billing_month,
                                       free_quota, price_per_call_idr,
                                       hard_cap_idr)
                snap = _consume_row(self.pillar, billing_month, row, count)
                conn.execute(
                    "UPDATE usage_metering_state SET calls_used = %s, "
                    "updated_at = clock_timestamp() WHERE pillar = %s "
                    "AND tenant_hash = %s AND billing_month = %s",
                    (snap.calls_used, self.pillar, tenant_hash(tenant_id),
                     billing_month))
                return snap

    def register(self, tenant_id: str, billing_month: str,
                 free_quota: int = DEFAULT_FREE_QUOTA,
                 price_per_call_idr: Decimal = DEFAULT_PRICE_IDR,
                 hard_cap_idr: Decimal = DEFAULT_HARD_CAP_IDR,
                 initial_calls: int = 0) -> MeterSnapshot:
        with self._conn() as conn:
            with conn.transaction():
                row = self._locked_row(conn, tenant_id, billing_month,
                                       free_quota, price_per_call_idr,
                                       hard_cap_idr)
                conn.execute(
                    "UPDATE usage_metering_state SET free_quota_calls = %s, "
                    "calls_used = GREATEST(calls_used, %s), "
                    "price_per_call_idr = %s, hard_cap_idr = %s, "
                    "updated_at = clock_timestamp() WHERE pillar = %s "
                    "AND tenant_hash = %s AND billing_month = %s",
                    (int(free_quota), int(initial_calls),
                     _money(price_per_call_idr),
                     _money(hard_cap_idr), self.pillar,
                     tenant_hash(tenant_id), billing_month))
                row["calls_used"] = max(int(row["calls_used"]),
                                        int(initial_calls))
                row.update({"free_quota_calls": int(free_quota),
                            "price_per_call_idr": str(_money(price_per_call_idr)),
                            "hard_cap_idr": str(_money(hard_cap_idr))})
                return _snapshot(self.pillar, billing_month, row)

    def snapshot(self, tenant_id: str, billing_month: str,
                 free_quota: int = DEFAULT_FREE_QUOTA,
                 price_per_call_idr: Decimal = DEFAULT_PRICE_IDR,
                 hard_cap_idr: Decimal = DEFAULT_HARD_CAP_IDR) -> MeterSnapshot:
        with self._conn() as conn:
            with conn.transaction():
                row = self._locked_row(conn, tenant_id, billing_month,
                                       free_quota, price_per_call_idr,
                                       hard_cap_idr)
                return _snapshot(self.pillar, billing_month, row)


def metering_state_from_env(pillar: str, environ=None):
    """Backend bersama dari env; None = in-memory per proses (default)."""
    env = os.environ if environ is None else environ
    backend = str(env.get("VERITY_METERING_STATE_BACKEND") or "").strip().lower()
    if not backend or backend == "memory":
        return None
    if backend == "file":
        state_dir = (env.get("VERITY_METERING_SHARED_STATE_DIR")
                     or env.get("VERITY_GUARD_SHARED_STATE_DIR"))
        if not state_dir:
            raise SystemExit(
                "ERR_CONFIG: VERITY_METERING_STATE_BACKEND=file mewajibkan "
                "VERITY_METERING_SHARED_STATE_DIR.")
        return FileMeteringState(pillar, state_dir)
    if backend == "postgres":
        url = env.get("DATABASE_URL")
        if not url:
            raise SystemExit(
                "ERR_CONFIG: VERITY_METERING_STATE_BACKEND=postgres "
                "mewajibkan DATABASE_URL (dan migrasi 0011).")
        return PostgresMeteringState(pillar, url)
    raise SystemExit(
        "ERR_CONFIG: VERITY_METERING_STATE_BACKEND harus memory|file|postgres.")
