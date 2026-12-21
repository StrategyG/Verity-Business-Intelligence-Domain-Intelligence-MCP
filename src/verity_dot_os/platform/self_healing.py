"""LEGACY pustaka self-healing Dot-OS.

Kemampuan ini DUPLIKAT server Swarm existing (8070, ``verity_swarm``:
recovery ledger, schema-drift canary, benchmark k-anonymity, what-if,
HITL, ingest metadata) dengan state persisten tenant-scoped. File ini
dipertahankan sebagai pustaka/golden-test, BUKAN kemampuan baru dan
tidak diekspos ulang server Dot-OS (8080).
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
import hashlib

from verity_dot_os.core.security import ZERO, PiiLeakError, EvidenceGuardV2, r2


class DriftDetectedError(ValueError):
    code = "ERR_SCHEMA_DRIFT"


class KAnonymityError(PermissionError):
    code = "ERR_K_ANONYMITY_THRESHOLD_NOT_MET"


class InvalidStateTransitionError(ValueError):
    code = "ERR_INVALID_RECOVERY_TRANSITION"


# ---------------------------------------------------------------------------
# 1. Zero-Friction Ingestion (In-Memory Stream, DKIM/SPF Verified, Zero Raw Storage)
# ---------------------------------------------------------------------------
class ZeroFrictionIngestor:
    def __init__(self):
        self._seen_hashes: set[str] = set()
        self.raw_files_stored_on_disk: int = 0

    def ingest_in_memory(
        self,
        tenant_id: str,
        channel: str,
        raw_bytes: bytes,
        dkim_passed: bool = True,
        spf_passed: bool = True,
    ) -> dict:
        if channel == "EMAIL_FORWARD" and not (dkim_passed and spf_passed):
            raise PermissionError("ERR_EMAIL_AUTH_FAILED: Email-to-Audit wajib lolos validasi DKIM & SPF.")
        idem_hash = hashlib.sha256(raw_bytes + tenant_id.encode("utf-8") + channel.encode("utf-8")).hexdigest()
        if idem_hash in self._seen_hashes:
            return {"status": "DUPLICATE_SKIPPED", "idempotency_hash": idem_hash, "raw_files_stored_on_disk": 0}
        self._seen_hashes.add(idem_hash)
        # Stream processed purely in RAM; raw_bytes discarded -> Zero Raw File Storage
        return {
            "status": "INGESTED_IN_MEMORY",
            "idempotency_hash": idem_hash,
            "bytes_processed": len(raw_bytes),
            "raw_files_stored_on_disk": self.raw_files_stored_on_disk,
        }


# ---------------------------------------------------------------------------
# 2. Closed-Loop Recovery Ledger (7-State Machine + Real-World Recovery Rate)
# ---------------------------------------------------------------------------
ALLOWED_TRANSITIONS = {
    "PENDING_APPROVAL": {"APPROVED", "REJECTED_BY_PLATFORM"},
    "APPROVED": {"SUBMITTED_TO_PLATFORM"},
    "SUBMITTED_TO_PLATFORM": {"PARTIAL_PAID", "REJECTED_BY_PLATFORM", "RECONCILED_IN_BANK"},
    "PARTIAL_PAID": {"RECONCILED_IN_BANK"},
    "REJECTED_BY_PLATFORM": set(),
    "RECONCILED_IN_BANK": set(),
}


@dataclass
class RecoveryTicket:
    claim_ref: str
    canonical_incident_key: str
    claimed_amount_idr: Decimal
    fencing_token: int
    status: str = "PENDING_APPROVAL"
    recovered_amount_idr: Decimal = ZERO
    bank_mutation_ref: str | None = None
    history: list[dict] = field(default_factory=list)


class ClosedLoopRecoveryLedger:
    def __init__(self):
        self.tickets: dict[str, RecoveryTicket] = {}

    def register(self, claim_ref: str, incident_key: str, claimed_idr: Decimal, fencing_token: int, actor_id: str) -> RecoveryTicket:
        t = RecoveryTicket(claim_ref, incident_key, r2(claimed_idr), fencing_token)
        t.history.append({"status": "PENDING_APPROVAL", "actor_id": actor_id, "ts": datetime.now(timezone.utc).isoformat()})
        self.tickets[claim_ref] = t
        return t

    def transition(
        self,
        claim_ref: str,
        next_status: str,
        actor_id: str,
        recovered_idr: Decimal = ZERO,
        bank_mutation_ref: str | None = None,
    ) -> RecoveryTicket:
        t = self.tickets[claim_ref]
        if next_status not in ALLOWED_TRANSITIONS[t.status]:
            raise InvalidStateTransitionError(f"ERR_INVALID_RECOVERY_TRANSITION: {t.status} -> {next_status} dilarang.")
        if next_status == "RECONCILED_IN_BANK" and not bank_mutation_ref:
            raise InvalidStateTransitionError("ERR_INVALID_RECOVERY_TRANSITION: RECONCILED_IN_BANK wajib menyertakan bank_mutation_ref MCP #2.")
        t.status = next_status
        if recovered_idr > ZERO:
            t.recovered_amount_idr = r2(t.recovered_amount_idr + recovered_idr)
        if bank_mutation_ref:
            t.bank_mutation_ref = bank_mutation_ref
        t.history.append({
            "status": next_status,
            "actor_id": actor_id,
            "recovered_idr": f"{t.recovered_amount_idr:.2f}",
            "bank_mutation_ref": bank_mutation_ref,
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        return t

    def real_world_telemetry(self) -> dict:
        submitted = [t for t in self.tickets.values() if t.status in ("SUBMITTED_TO_PLATFORM", "PARTIAL_PAID", "REJECTED_BY_PLATFORM", "RECONCILED_IN_BANK")]
        total_claimed = r2(sum((t.claimed_amount_idr for t in submitted), ZERO))
        total_recovered = r2(sum((t.recovered_amount_idr for t in submitted), ZERO))
        rate = r2(total_recovered / total_claimed * Decimal("100")) if total_claimed > ZERO else ZERO
        return {
            "submitted_claims_count": len(submitted),
            "total_claimed_idr": f"{total_claimed:.2f}",
            "total_recovered_in_bank_idr": f"{total_recovered:.2f}",
            "real_world_recovery_rate_pct": f"{rate:.2f}",
        }


# ---------------------------------------------------------------------------
# 3. Schema Drift Canary & Hot-Reload Rule-Packs (Zero PII Alert)
# ---------------------------------------------------------------------------
class HotReloadRulePackManager:
    def __init__(self, initial_mapping: dict[str, str]):
        self.version = "v1.0"
        self.header_mapping = dict(initial_mapping)
        self.canary_alerts: list[dict] = []

    def validate_headers(self, source_platform: str, incoming_headers: list[str], sample_row_ignored: dict | None = None) -> dict:
        # sample_row_ignored is intentionally NEVER stored in canary alerts (Zero PII)
        expected = set(self.header_mapping.values())
        detected = set(incoming_headers)
        missing = sorted(expected - detected)
        if missing:
            alert = {
                "source_platform": source_platform,
                "rule_pack_version": self.version,
                "expected_headers": sorted(expected),
                "detected_headers": sorted(detected),
                "missing_headers": missing,
                "contains_row_data": False,
            }
            # Sanity check: ensure no PII leaked even in header names
            EvidenceGuardV2.assert_zero_pii(" ".join(incoming_headers))
            self.canary_alerts.append(alert)
            raise DriftDetectedError(f"ERR_SCHEMA_DRIFT: Kolom hilang {missing} pada {source_platform}.")
        return {"status": "SCHEMA_OK", "rule_pack_version": self.version}

    def hot_reload(self, new_version: str, new_mapping: dict[str, str], regression_passed: bool) -> dict:
        if not regression_passed:
            raise ValueError("ERR_REGRESSION_REQUIRED: Rule-Pack baru wajib lulus Golden Test Sandbox sebelum hot-reload.")
        self.version = new_version
        self.header_mapping = dict(new_mapping)
        return {"status": "HOT_RELOADED", "active_version": self.version}


# ---------------------------------------------------------------------------
# 4. Anonymized Zero-PII Network Benchmarks (k-Anonymity >= 10)
# ---------------------------------------------------------------------------
def compute_zero_pii_benchmark(industry_category: str, tenant_ratios: list[Decimal], min_k: int = 10) -> dict:
    if len(tenant_ratios) < min_k:
        raise KAnonymityError(
            f"ERR_K_ANONYMITY_THRESHOLD_NOT_MET: Hanya {len(tenant_ratios)} tenant pada kategori '{industry_category}' (minimum k={min_k})."
        )
    vals = sorted(r2(x) for x in tenant_ratios)
    n = len(vals)

    def pct(p: int) -> Decimal:
        idx = int((Decimal(p) / Decimal("100")) * Decimal(n - 1))
        return vals[idx]

    return {
        "industry_category": industry_category,
        "tenant_sample_size": n,
        "p25_ratio": f"{pct(25):.2f}",
        "p50_ratio": f"{pct(50):.2f}",
        "p75_ratio": f"{pct(75):.2f}",
        "p90_ratio": f"{pct(90):.2f}",
        "pii_included": False,
    }
