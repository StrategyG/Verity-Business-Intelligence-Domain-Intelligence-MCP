from decimal import Decimal
from pathlib import Path
from typing import Optional

from verity.domain.decimal_math import parse_flexible_date
from verity.domain.models import FeeRule

try:
    import yaml as _yaml
except ImportError:
    _yaml = None


def _coerce_scalar(raw: str):
    cleaned = raw.strip().strip('"').strip("'")
    low = raw.strip().lower()
    if low in ("null", "none", "~", ""):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    return cleaned


def _parse_rules_yaml_fallback(text: str) -> dict:
    marketplace = "shopee_id"
    rules: list[dict] = []
    current: Optional[dict] = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("marketplace:"):
            marketplace = s.split(":", 1)[1].strip().strip('"').strip("'")
        elif s.startswith("rules:"):
            continue
        elif s.startswith("- "):
            current = {}
            rules.append(current)
            rest = s[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                current[k.strip()] = _coerce_scalar(v.strip())
        elif ":" in s and current is not None:
            k, v = s.split(":", 1)
            current[k.strip()] = _coerce_scalar(v.strip())
    return {"marketplace": marketplace, "rules": rules}


def load_fee_rules_from_yaml(yaml_path: str | Path) -> list[FeeRule]:
    text = Path(yaml_path).read_text(encoding="utf-8")
    data = _yaml.safe_load(text) if _yaml is not None else _parse_rules_yaml_fallback(text)
    marketplace = data["marketplace"]
    parsed: list[FeeRule] = []
    for item in data.get("rules", []):
        parsed.append(
            FeeRule(
                marketplace=marketplace,
                seller_tier=str(item["seller_tier"]).strip().lower(),
                category_code=str(item["category_code"]).strip(),
                admin_rate_pct=Decimal(str(item["admin_rate_pct"])),
                admin_fee_cap_idr=Decimal(str(item["admin_fee_cap_idr"])) if item.get("admin_fee_cap_idr") is not None else None,
                service_rate_pct=Decimal(str(item["service_rate_pct"])),
                service_fee_cap_idr=Decimal(str(item["service_fee_cap_idr"])) if item.get("service_fee_cap_idr") is not None else None,
                processing_fee_idr=Decimal(str(item["processing_fee_idr"])),
                vat_rate_pct=Decimal(str(item.get("vat_rate_pct", "0.0000"))),
                is_vat_inclusive=bool(item.get("is_vat_inclusive", True)),
                version=str(item["version"]),
                source_url=str(item.get("source_url", "")),
                effective_from=parse_flexible_date(item["effective_from"]),
                effective_to=parse_flexible_date(item["effective_to"]) if item.get("effective_to") else None,
                verified_by=str(item.get("verified_by", "verity_ops")),
            )
        )
    return parsed
