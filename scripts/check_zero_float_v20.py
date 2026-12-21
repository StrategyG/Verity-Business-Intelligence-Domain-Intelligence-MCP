#!/usr/bin/env python3
"""Zero-Float AST Linter for Verity BI v2.0.0 additive packages (MCP #4-#6 & 14-Agent Swarm)."""
import ast
import pathlib
import sys

TARGET_PACKAGES = ("verity_compliance", "verity_lead_risk", "verity_marketing", "verity_swarm", "verity_dot_os")


def scan_directory(src_dir: pathlib.Path) -> tuple[int, list[str]]:
    violations: list[str] = []
    scanned = 0
    for pkg in TARGET_PACKAGES:
        pkg_dir = src_dir / pkg
        if not pkg_dir.exists():
            continue
        for py_file in sorted(pkg_dir.rglob("*.py")):
            if py_file.name == "__init__.py":
                continue
            scanned += 1
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, float):
                    violations.append(f"{py_file}:{node.lineno}: float literal {node.value!r}")
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                    violations.append(f"{py_file}:{node.lineno}: float() call")
    return scanned, violations


if __name__ == "__main__":
    root = pathlib.Path(__file__).resolve().parents[1] / "src"
    scanned, violations = scan_directory(root)
    if violations:
        print("ZERO-FLOAT VIOLATIONS FOUND:")
        for v in violations:
            print("  -", v)
        sys.exit(1)
    print(f"ZERO-FLOAT OVERLAY PASSED: {scanned} files across MCP #4-#6, 14-Agent Swarm & Dot-OS/Reverse-MCP verified with 0 float violations.")
