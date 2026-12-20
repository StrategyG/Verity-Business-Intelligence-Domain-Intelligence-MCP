from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


class LockConflictError(RuntimeError):
    code = "ERR_LOCK_CONFLICT"


class FencingTokenMismatchError(RuntimeError):
    code = "ERR_FENCING_TOKEN_MISMATCH"


ACQUIRE_LEASE_SQL = """
INSERT INTO job_leases (lease_key, tenant_id, fencing_token, lease_expires_at, acquired_by)
VALUES (:lease_key, :tenant_id, 1, CURRENT_TIMESTAMP + INTERVAL '5 minutes', :worker_id)
ON CONFLICT (lease_key) DO UPDATE
SET fencing_token = job_leases.fencing_token + 1,
    lease_expires_at = CURRENT_TIMESTAMP + INTERVAL '5 minutes',
    acquired_by = :worker_id
WHERE job_leases.lease_expires_at < CURRENT_TIMESTAMP
RETURNING fencing_token;
"""

VERIFY_FENCING_SQL = "SELECT fencing_token FROM job_leases WHERE lease_key = :lease_key;"

RELEASE_LEASE_SQL = """
UPDATE job_leases
SET lease_expires_at = CURRENT_TIMESTAMP - INTERVAL '1 second'
WHERE lease_key = :lease_key AND fencing_token = :fencing_token;
"""


@dataclass
class _LeaseEntry:
    tenant_id: str
    fencing_token: int
    lease_expires_at: datetime
    acquired_by: str


class InMemoryLeaseManager:
    def __init__(self):
        self._leases: dict[str, _LeaseEntry] = {}

    def acquire(self, tenant_id: str, worker_id: str, ttl_seconds: int = 300, now: datetime | None = None) -> int:
        now = now or datetime.now(timezone.utc)
        key = f"audit:{tenant_id}"
        existing = self._leases.get(key)
        if existing is None:
            entry = _LeaseEntry(tenant_id, 1, now + timedelta(seconds=ttl_seconds), worker_id)
            self._leases[key] = entry
            return entry.fencing_token
        if existing.lease_expires_at < now:
            entry = _LeaseEntry(tenant_id, existing.fencing_token + 1, now + timedelta(seconds=ttl_seconds), worker_id)
            self._leases[key] = entry
            return entry.fencing_token
        raise LockConflictError(f"ERR_LOCK_CONFLICT: Lease '{key}' sedang aktif dimiliki oleh {existing.acquired_by}")

    def verify_fencing_token_before_commit(self, tenant_id: str, expected_token: int) -> None:
        key = f"audit:{tenant_id}"
        existing = self._leases.get(key)
        if existing is None or existing.fencing_token != expected_token:
            raise FencingTokenMismatchError(
                f"ERR_FENCING_TOKEN_MISMATCH: expected={expected_token}, active={existing.fencing_token if existing else None}"
            )
