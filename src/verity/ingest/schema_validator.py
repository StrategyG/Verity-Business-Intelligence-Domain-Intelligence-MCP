import json
from pathlib import Path

try:
    import yaml as _yaml
except ImportError:
    _yaml = None


class SchemaDriftError(ValueError):
    code = "ERR_SCHEMA_DRIFT"

    def __init__(self, report_type: str, missing_fields: list[str], detected_columns: list[str]):
        self.report_type = report_type
        self.missing_fields = missing_fields
        self.detected_columns = detected_columns
        super().__init__(f"ERR_SCHEMA_DRIFT: Validasi skema gagal untuk '{report_type}'. Kolom hilang: {missing_fields}")

    def to_dict(self) -> dict:
        return {
            "error_code": self.code,
            "message": str(self),
            "missing_canonical_fields": self.missing_fields,
            "detected_columns": self.detected_columns,
        }


def _parse_simple_yaml(text: str) -> dict:
    root: dict = {}
    stack: list[tuple[int, dict | list]] = [(-1, root)]
    lines = text.splitlines()
    for i, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        container = stack[-1][1]
        if stripped.startswith("- "):
            val = stripped[2:].strip().strip('"').strip("'")
            if isinstance(container, list):
                container.append(val)
            continue
        if ":" in stripped:
            key, rest = stripped.split(":", 1)
            key = key.strip().strip('"').strip("'")
            rest = rest.strip()
            if not rest:
                next_is_list = False
                for nxt in lines[i + 1:]:
                    ns = nxt.strip()
                    if ns and not ns.startswith("#"):
                        next_is_list = ns.startswith("- ")
                        break
                new_obj: dict | list = [] if next_is_list else {}
                if isinstance(container, dict):
                    container[key] = new_obj
                stack.append((indent, new_obj))
            elif rest.startswith("[") and rest.endswith("]"):
                if isinstance(container, dict):
                    container[key] = json.loads(rest)
            else:
                if isinstance(container, dict):
                    container[key] = rest.strip('"').strip("'")
    return root


def load_schema_config(yaml_path: str | Path) -> dict:
    text = Path(yaml_path).read_text(encoding="utf-8")
    return _yaml.safe_load(text) if _yaml is not None else _parse_simple_yaml(text)


def try_resolve_column_map(headers: list[str], schema_cfg: dict, report_type: str) -> tuple[dict[str, str], list[str]]:
    """Return (resolved_map, missing_required_fields) without raising, used for smart header/sheet scanning."""
    spec = schema_cfg["mappings"][report_type]
    header_lookup = {str(h).strip(): str(h).strip() for h in headers if h is not None and str(h).strip()}
    resolved: dict[str, str] = {}
    for canonical, alias_list in spec["aliases"].items():
        for alias in alias_list:
            if alias in header_lookup:
                resolved[canonical] = header_lookup[alias]
                break
    missing = [req for req in spec["required"] if req not in resolved]
    return resolved, missing


def resolve_column_map(headers: list[str], schema_cfg: dict, report_type: str) -> dict[str, str]:
    resolved, missing = try_resolve_column_map(headers, schema_cfg, report_type)
    if missing:
        raise SchemaDriftError(report_type=report_type, missing_fields=missing, detected_columns=[str(h) for h in headers if h])
    return resolved
