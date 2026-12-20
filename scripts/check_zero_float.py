#!/usr/bin/env python3
"""Static AST linter enforcing Zero-Float Arithmetic across Verity BI MCP #1, #2, #3 & Executive Gateway."""
import ast
import sys
from pathlib import Path


def scan_file(path: Path) -> list[str]:
    violations: list[str] = []
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))

    allowed_isinstance_float_ids: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "isinstance"
            and len(node.args) == 2
        ):
            second = node.args[1]
            if isinstance(second, ast.Name) and second.id == "float":
                allowed_isinstance_float_ids.add(id(second))

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            violations.append(
                f"{path}:{node.lineno}: Forbidden float literal ({node.value!r}); use Decimal('{node.value}') instead."
            )
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
            violations.append(
                f"{path}:{node.lineno}: Forbidden float() call; use Decimal arithmetic instead."
            )
        elif isinstance(node, ast.Name) and node.id == "float" and id(node) not in allowed_isinstance_float_ids:
            violations.append(
                f"{path}:{node.lineno}: Forbidden float type reference; use Decimal instead."
            )

    return violations


def scan_directory(domain_dir: Path) -> list[str]:
    all_violations: list[str] = []
    for py_file in sorted(domain_dir.rglob("*.py")):
        all_violations.extend(scan_file(py_file))
    return all_violations


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    targets = [
        root / "src" / "verity" / "domain",
        root / "src" / "verity_finance" / "domain",
        root / "src" / "verity_finance" / "core",
        root / "src" / "verity_inventory" / "domain",
        root / "src" / "verity_inventory" / "core",
        root / "src" / "verity_gateway" / "domain",
        root / "src" / "verity_gateway" / "core",
    ]
    existing = [t for t in targets if t.exists()]
    if not existing:
        print("ERROR: No Verity domain directories found.", file=sys.stderr)
        return 2

    violations: list[str] = []
    py_count = 0
    for target in existing:
        py_count += len(list(target.rglob("*.py")))
        violations.extend(scan_directory(target))

    if violations:
        print("ZERO-FLOAT AST LINTER FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(
        f"ZERO-FLOAT AST LINTER PASSED: {py_count} domain/core files across MCP #1, #2, #3 & Gateway v0.2 verified with 0 float violations."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
