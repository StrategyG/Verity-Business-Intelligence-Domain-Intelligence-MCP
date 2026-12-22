"""Verity Reverse-MCP — Event-Driven Push-Trigger & Fenced HITL Alert Engine.

Zero-Float Decimal arithmetic. Evaluates deterministic audit outcomes from
MCP #1-#6 and Dot-OS Zero-Friction Ingestion, enforces deduplication, cooldown,
Hard-Cap anti-alert-storm, EvidenceGuardV2 (Rp0 deviation), UU PDP Zero-PII,
HMAC-SHA256 webhook signing (anti-replay 300s), and single-use fencing_token HITL.

Batas: mesin ini hanya menghasilkan trigger/alert + tiket HITL persisten
(bila server menyimpan state-nya). Tidak ada pengiriman keluar
email/WhatsApp/webhook yang dilakukan di sini.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import hmac
import json
import secrets
import threading

from verity_dot_os.core.security import (
    EvidenceGuardV2,
    HallucinationError,
    assert_zero_secret_in_args,
    fmt_idr,
    r2,
)

SUPPORTED_TRIGGER_CODES = frozenset({
    "TRIG_STOCKOUT_AD_BURN",
    "TRIG_ESCROW_SLA_CRITICAL",
    "TRIG_DUPLICATE_INVOICE",
    "TRIG_RTO_SLA_BREACH",
    "TRIG_SCHEMA_DRIFT_CANARY",
})

ADVISORY_ONLY_DOMAINS = frozenset({"TAX", "COMPLIANCE", "CREDIT", "LEAD_RISK"})
ADVISORY_NOTE = (
    "ADVISORY-ONLY: Notifikasi ini bersifat indikatif untuk telaah manajemen "
    "dan tidak mengeksekusi tindakan hukum, pajak, atau kredit otomatis."
)
REPLAY_WINDOW_SECONDS = 300


class AlertStormCapError(RuntimeError):
    code = "ERR_ALERT_HARD_CAP_EXCEEDED"
    http_status = 429


class StaleFencingTokenError(PermissionError):
    code = "ERR_STALE_FENCING_TOKEN"


class WebhookSignatureError(PermissionError):
    code = "ERR_INVALID_WEBHOOK_SIGNATURE"


@dataclass(frozen=True)
class ReverseMCPTriggerRule:
    tenant_id: str
    trigger_code: str
    domain_source: str
    min_impact_idr: Decimal
    max_sla_days: int | None = None
    cooldown_seconds: int = 3600
    is_active: bool = True


@dataclass(frozen=True)
class ReverseMCPDispatchResult:
    dispatched: bool
    reason: str
    canonical_incident_key: str
    fencing_token: int | None = None
    hitl_status: str | None = None
    payload: dict | None = None
    headers: dict[str, str] | None = None
    used_fallback: bool = False


class ReverseMCPTriggerEngine:
    """Deterministic Push-Trigger & Fenced HITL Alert Dispatcher."""

    def __init__(self, webhook_secret: str | None = None,
                 max_alerts_per_tenant: int = 20) -> None:
        # Secret opsional di pustaka (server mewajibkannya saat
        # APP_ENV=production); tanpa secret payload tidak ditandatangani
        # dan verify menolak — tidak ada secret bawaan/demo.
        if webhook_secret is not None and len(webhook_secret) < 16:
            raise ValueError("ERR_WEAK_WEBHOOK_SECRET: Webhook secret minimal 16 karakter.")
        self._webhook_secret = webhook_secret or None
        self._max_alerts_per_tenant = max_alerts_per_tenant
        self._last_sent_epoch: dict[str, int] = {}
        self._tenant_dispatch_count: dict[str, int] = {}
        self._hitl_tickets: dict[str, dict] = {}
        # Nonce webhook sekali pakai: nonce -> epoch kedaluwarsa.
        self._seen_nonces: dict[str, int] = {}
        self._nonce_lock = threading.Lock()
        self._hitl_lock = threading.Lock()

    @staticmethod
    def build_incident_key(tenant_id: str, trigger_code: str, entity_ref: str) -> str:
        raw = f"{tenant_id}|{trigger_code}|{entity_ref.strip().upper()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @property
    def signing_configured(self) -> bool:
        return self._webhook_secret is not None

    def sign_payload(self, payload_bytes: bytes, timestamp_epoch: int,
                     nonce: str | None = None) -> dict[str, str]:
        if not self._webhook_secret:
            raise ValueError("ERR_CONFIG: VERITY_REVERSE_MCP_WEBHOOK_SECRET belum dikonfigurasi.")
        nonce = nonce or secrets.token_hex(16)
        signed_msg = f"{timestamp_epoch}.{nonce}.".encode("utf-8") + payload_bytes
        sig = hmac.new(
            self._webhook_secret.encode("utf-8"),
            signed_msg,
            hashlib.sha256,
        ).hexdigest()
        return {
            "Content-Type": "application/json",
            "X-Verity-Timestamp": str(timestamp_epoch),
            "X-Verity-Nonce": nonce,
            "X-Verity-Signature": f"v1={sig}",
        }

    def verify_webhook_signature(
        self,
        payload_bytes: bytes,
        headers: dict[str, str],
        now_epoch: int | None = None,
    ) -> bool:
        norm = {k.lower(): v for k, v in headers.items()}
        ts_raw = norm.get("x-verity-timestamp")
        nonce = (norm.get("x-verity-nonce") or "").strip()
        sig_raw = norm.get("x-verity-signature", "")
        if not ts_raw or not nonce or not sig_raw.startswith("v1="):
            raise WebhookSignatureError("ERR_INVALID_WEBHOOK_SIGNATURE: Header tanda tangan/nonce tidak lengkap.")
        if len(nonce) > 128:
            raise WebhookSignatureError("ERR_INVALID_WEBHOOK_SIGNATURE: Nonce terlalu panjang.")
        try:
            ts = int(ts_raw)
        except (TypeError, ValueError) as exc:
            raise WebhookSignatureError("ERR_INVALID_WEBHOOK_SIGNATURE: Timestamp webhook bukan bilangan bulat.") from exc
        now = now_epoch if now_epoch is not None else int(datetime.now(timezone.utc).timestamp())
        if abs(now - ts) > REPLAY_WINDOW_SECONDS:
            raise WebhookSignatureError("ERR_INVALID_WEBHOOK_SIGNATURE: Timestamp webhook kedaluwarsa (replay guard).")

        expected = self.sign_payload(payload_bytes, ts, nonce=nonce)["X-Verity-Signature"]
        if not hmac.compare_digest(expected, sig_raw):
            raise WebhookSignatureError("ERR_INVALID_WEBHOOK_SIGNATURE: HMAC-SHA256 tidak cocok.")
        # Konsumsi nonce atomik: replay (termasuk bersamaan) tepat satu lolos.
        with self._nonce_lock:
            self._seen_nonces = {
                n: exp for n, exp in self._seen_nonces.items() if exp > now}
            if nonce in self._seen_nonces:
                raise WebhookSignatureError(
                    "ERR_WEBHOOK_REPLAY: Nonce sudah dipakai; replay ditolak.")
            self._seen_nonces[nonce] = ts + REPLAY_WINDOW_SECONDS
        return True

    def evaluate_and_dispatch(
        self,
        rule: ReverseMCPTriggerRule,
        entity_ref: str,
        impact_idr: Decimal,
        proposed_action: str,
        sla_days_left: int | None = None,
        draft_message: str | None = None,
        extra_metadata: dict | None = None,
        now_epoch: int | None = None,
    ) -> ReverseMCPDispatchResult:
        if rule.trigger_code not in SUPPORTED_TRIGGER_CODES:
            raise ValueError(f"ERR_UNSUPPORTED_TRIGGER_CODE: {rule.trigger_code}")
        if extra_metadata:
            assert_zero_secret_in_args(extra_metadata)

        incident_key = self.build_incident_key(rule.tenant_id, rule.trigger_code, entity_ref)
        if not rule.is_active:
            return ReverseMCPDispatchResult(False, "RULE_INACTIVE", incident_key)

        impact = r2(impact_idr)
        min_impact = r2(rule.min_impact_idr)
        if impact < min_impact:
            return ReverseMCPDispatchResult(False, "BELOW_IMPACT_THRESHOLD", incident_key)

        if rule.max_sla_days is not None and sla_days_left is not None and sla_days_left > rule.max_sla_days:
            return ReverseMCPDispatchResult(False, "OUTSIDE_SLA_WINDOW", incident_key)

        now = now_epoch if now_epoch is not None else int(datetime.now(timezone.utc).timestamp())
        last_sent = self._last_sent_epoch.get(incident_key)
        if last_sent is not None and (now - last_sent) < rule.cooldown_seconds:
            return ReverseMCPDispatchResult(False, "COOLDOWN_SUPPRESSED", incident_key)

        sent_count = self._tenant_dispatch_count.get(rule.tenant_id, 0)
        if sent_count >= self._max_alerts_per_tenant:
            raise AlertStormCapError(
                f"ERR_ALERT_HARD_CAP_EXCEEDED: Batas maksimum {self._max_alerts_per_tenant} alert tenant tercapai."
            )

        locked_metrics = {"impact_idr": f"{impact:.2f}"}
        fallback_msg = (
            f"[VERITY ALERT {rule.trigger_code}] Dampak terdeteksi {fmt_idr(impact)} "
            f"pada {entity_ref}. Usulan aksi HITL: {proposed_action}."
        )
        candidate = draft_message or fallback_msg
        EvidenceGuardV2.assert_zero_pii(candidate)

        used_fallback = False
        try:
            EvidenceGuardV2.verify_numbers(candidate, locked_metrics)
            verified_msg = candidate
        except HallucinationError:
            used_fallback = True
            verified_msg = fallback_msg

        advisory = ADVISORY_NOTE if rule.domain_source.upper() in ADVISORY_ONLY_DOMAINS else None

        # Fencing token acak 62-bit: urutan 1001/1002 draf zip bisa
        # ditebak pihak yang melihat satu token.
        token = secrets.randbits(62) + 1
        self._last_sent_epoch[incident_key] = now
        self._tenant_dispatch_count[rule.tenant_id] = sent_count + 1

        payload = {
            "event_type": "verity.reverse_mcp.alert.v1",
            "trigger_code": rule.trigger_code,
            "domain_source": rule.domain_source.upper(),
            "canonical_incident_key": incident_key,
            "fencing_token": token,
            "hitl_status": "PENDING_APPROVAL",
            "executive_metrics_locked": locked_metrics,
            "message": verified_msg,
            "proposed_action": proposed_action,
            "advisory_disclaimer": advisory,
        }
        payload_bytes = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        headers = self.sign_payload(payload_bytes, now) if self.signing_configured else None
        evidence_hash = hashlib.sha256(payload_bytes).hexdigest()

        self._hitl_tickets[incident_key] = {
            "tenant_id": rule.tenant_id,
            "fencing_token": token,
            "status": "PENDING_APPROVAL",
            "approved_by": None,
            "trigger_code": rule.trigger_code,
            "domain_source": rule.domain_source.upper(),
            "entity_ref": entity_ref,
            "impact_idr": f"{impact:.2f}",
            "proposed_action": proposed_action,
            "message": verified_msg,
            "advisory_disclaimer_attached": advisory is not None,
            "evidence_hash": evidence_hash,
            "dispatched_at_epoch": now,
            "history": [{
                "status": "PENDING_APPROVAL", "actor_id": None,
                "ts_epoch": now, "evidence_hash": evidence_hash,
            }],
        }

        return ReverseMCPDispatchResult(
            dispatched=True,
            reason="DISPATCHED",
            canonical_incident_key=incident_key,
            fencing_token=token,
            hitl_status="PENDING_APPROVAL",
            payload=payload,
            headers=headers,
            used_fallback=used_fallback,
        )

    def approve_with_fencing_token(
        self,
        canonical_incident_key: str,
        fencing_token: int,
        principal=None,
        decision: str = "APPROVED",
        now_epoch: int | None = None,
    ) -> dict:
        """Putuskan HITL sekali pakai oleh principal terautentikasi ber-role approver."""
        if decision not in ("APPROVED", "REJECTED"):
            raise ValueError("ERR_VALIDATION_FAILED: decision harus APPROVED atau REJECTED.")
        principal_id = getattr(principal, "principal_id", None)
        principal_tenant = getattr(principal, "tenant_id", None)
        roles = getattr(principal, "roles", None)
        if not principal_id or not principal_tenant or roles is None:
            raise StaleFencingTokenError(
                "ERR_PRINCIPAL_REQUIRED: approval mewajibkan principal terautentikasi.")
        if "approver" not in roles:
            raise StaleFencingTokenError(
                "ERR_APPROVER_ROLE_REQUIRED: principal tanpa role approver ditolak.")
        with self._hitl_lock:
            ticket = self._hitl_tickets.get(canonical_incident_key)
            if not ticket:
                raise KeyError("ERR_TICKET_NOT_FOUND")
            if ticket.get("tenant_id") != principal_tenant:
                raise StaleFencingTokenError(
                    "ERR_TENANT_MISMATCH: principal tenant lain tidak boleh memutuskan tiket ini.")
            if ticket["status"] != "PENDING_APPROVAL" or not hmac.compare_digest(
                    str(ticket["fencing_token"]), str(fencing_token)):
                raise StaleFencingTokenError(
                    "ERR_STALE_FENCING_TOKEN: Token sudah digunakan, kedaluwarsa, atau tidak cocok."
                )
            now = now_epoch if now_epoch is not None else int(datetime.now(timezone.utc).timestamp())
            ticket["status"] = decision
            ticket["approved_by"] = principal_id
            ticket.setdefault("history", []).append({
                "status": decision, "actor_id": principal_id,
                "principal_id": principal_id, "tenant_id": principal_tenant,
                "decision": decision, "ts_epoch": now,
                "timestamp_utc": datetime.fromtimestamp(now, timezone.utc).isoformat(),
                "evidence_hash": ticket.get("evidence_hash", ""),
            })
            return dict(ticket)

    # --- persistensi state (server menyimpan ke store tenant-scoped) -----
    def export_state(self) -> dict:
        return {
            "last_sent_epoch": dict(self._last_sent_epoch),
            "tenant_dispatch_count": dict(self._tenant_dispatch_count),
            "hitl_tickets": json.loads(json.dumps(self._hitl_tickets)),
            "seen_nonces": dict(self._seen_nonces),
        }

    def import_state(self, state: dict) -> None:
        state = state or {}
        self._last_sent_epoch = {
            str(k): int(v) for k, v in (state.get("last_sent_epoch") or {}).items()}
        self._tenant_dispatch_count = {
            str(k): int(v)
            for k, v in (state.get("tenant_dispatch_count") or {}).items()}
        self._hitl_tickets = dict(state.get("hitl_tickets") or {})
        self._seen_nonces = {
            str(k): int(v) for k, v in (state.get("seen_nonces") or {}).items()}
