"""Strict read-only LLM prompt templates & Evidence Contract guard (TDD v0.2 Sec. 6)."""
import json
from typing import Any

from verity.ai_narrator.evidence_guard import EvidenceGuardV2, PostGenerationValidationError

SYSTEM_PROMPT_ID = """Anda adalah analis narasi eksekutif read-only untuk Verity Business Intelligence.

ATURAN MUTLAK (ANTI-HALUSINASI):
1. DILARANG melakukan perhitungan matematika mandiri atau mengarang angka baru.
2. Gunakan HANYA angka yang tercantum persis di dalam JSON `executive_metrics_locked`.
3. Setiap angka yang dikutip WAJIB dibungkus anotasi sitasi: [METRIC: <nama_field> = <nilai>].
4. Cantumkan versi aturan komisi aktif menggunakan tag: [RULE: <rule_version>].
5. Jangan pernah menyebutkan data pribadi pembeli (PII) atau membuat vonis hukum absolut.
6. Susun ringkasan singkat (maksimal 3 paragraf) yang menjelaskan temuan kebocoran dan langkah tindak lanjut klaim.
"""


def build_executive_narrative_prompt(locked_metrics: dict[str, Any], rule_version: str) -> dict[str, str]:
    """Build system + user prompt payload strictly scoped to locked_metrics JSON."""
    payload = {
        "rule_version": rule_version,
        "executive_metrics_locked": locked_metrics,
    }
    user_prompt = (
        "Susun ringkasan eksekutif audit marketplace berdasarkan metrik terkunci berikut "
        "dengan mematuhi kontrak sitasi [METRIC: ...] dan [RULE: ...]:\n\n"
        f"```json\n{json.dumps(payload, indent=2, ensure_ascii=False)}\n```"
    )
    return {
        "system": SYSTEM_PROMPT_ID.strip(),
        "user": user_prompt,
    }


def validate_or_fallback(
    candidate_narrative: str,
    locked_metrics: dict[str, Any],
    rule_version: str,
    allowed_literals: set | None = None,
) -> tuple[str, bool]:
    """Validate LLM narrative via EvidenceGuardV2; fall back deterministically if hallucination detected.

    Returns:
        (final_text, used_fallback)
    """
    try:
        EvidenceGuardV2.verify_payload(candidate_narrative, locked_metrics, allowed_literals=allowed_literals)
        return candidate_narrative, False
    except PostGenerationValidationError:
        return EvidenceGuardV2.render_deterministic_fallback(locked_metrics, rule_version), True
