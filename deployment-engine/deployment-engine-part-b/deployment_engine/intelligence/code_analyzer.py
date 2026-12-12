from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from .redactor import redact_text


MAX_SOURCE_BYTES = 512 * 1024
MAX_SNIPPET_FILES = 4
MAX_SNIPPET_CHARS = 12_000
PYTHON_SUFFIXES = {".py"}


class _StructureVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.imports: set[str] = set()
        self.functions: list[str] = []
        self.classes: list[str] = []
        self.route_count = 0
        self.environment_keys: set[str] = set()
        self.has_main_guard = False

    def visit_Import(self, node: ast.Import) -> None:
        self.imports.update(alias.name.split(".")[0] for alias in node.names)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            self.imports.add(node.module.split(".")[0])
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append(node.name)
        if any(
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and decorator.func.attr in {"get", "post", "put", "patch", "delete", "route"}
            for decorator in node.decorator_list
        ):
            self.route_count += 1
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.classes.append(node.name)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if (
            isinstance(node.value, ast.Attribute)
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id == "os"
            and node.value.attr == "environ"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            self.environment_keys.add(node.slice.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "os"
            and node.func.attr == "getenv"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            self.environment_keys.add(node.args[0].value)
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        test = node.test
        if (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "__name__"
            and any(
                isinstance(value, ast.Constant) and value.value == "__main__"
                for value in test.comparators
            )
        ):
            self.has_main_guard = True
        self.generic_visit(node)


class CodeAnalyzer:
    """Read-only Python structure analysis. Never imports or executes customer code."""

    def analyze(
        self,
        root: Path,
        scan: dict[str, Any],
        secret_scan: dict[str, Any],
    ) -> dict[str, Any]:
        root = root.resolve(strict=True)
        files: list[dict[str, Any]] = []
        import_counts: dict[str, int] = {}
        snippets: list[dict[str, str]] = []
        warnings: list[str] = []
        total_snippet_chars = 0

        secret_paths = {
            str(finding.get("path", ""))
            for finding in secret_scan.get("findings", [])
            if finding.get("path")
        }

        for item in scan.get("files", []):
            relative = str(item.get("path", ""))
            if not relative or Path(relative).is_absolute():
                warnings.append("Code analysis skipped an invalid file path.")
                continue
            if Path(relative).suffix.lower() not in PYTHON_SUFFIXES:
                files.append({
                   "path": relative,
                   "status": "unsupported_language",
                   "imports": [],
                   "functions": [],
                   "classes": [],
                   "route_count": 0,
                   "environment_keys": [],
                   "has_main_guard": False,
                 })
                continue
            path = root / relative
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(root)
                # Reject symlinks in any path component, even if they point inside root.
                current = root
                for part in Path(relative).parts:
                    current = current / part
                    if current.is_symlink():
                        raise OSError("symbolic links are not allowed")
                path = resolved
                if not path.is_file():
                    raise OSError("not a regular file")
                size = path.stat().st_size
            except (OSError, ValueError):
                warnings.append(f"Code analysis skipped inaccessible Python file: {relative}")
                continue
            if size > MAX_SOURCE_BYTES:
                warnings.append(f"Code analysis skipped oversized Python file: {relative}")
                continue

            try:
                source = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                warnings.append(f"Code analysis skipped unreadable Python file: {relative}")
                continue

            try:
                tree = ast.parse(source, filename=relative)
            except SyntaxError:
                files.append({
                    "path": relative,
                    "status": "syntax_error",
                    "imports": [],
                    "functions": [],
                    "classes": [],
                    "route_count": 0,
                    "environment_keys": [],
                    "has_main_guard": False,
                })
                continue

            visitor = _StructureVisitor()
            visitor.visit(tree)
            imports = sorted(visitor.imports)
            for name in imports:
                import_counts[name] = import_counts.get(name, 0) + 1

            files.append({
                "path": relative,
                "status": "parsed",
                "imports": imports,
                "functions": sorted(set(visitor.functions)),
                "classes": sorted(set(visitor.classes)),
                "route_count": visitor.route_count,
                "environment_keys": sorted(visitor.environment_keys),
                "has_main_guard": visitor.has_main_guard,
            })

            # Never include a file with a secret finding in external AI context.
            # Redaction is a secondary safeguard, not permission to share flagged files.
            if (
                relative not in secret_paths
                and len(snippets) < MAX_SNIPPET_FILES
                and total_snippet_chars < MAX_SNIPPET_CHARS
            ):
                sanitized, _ = redact_text(source[:MAX_SNIPPET_CHARS])
                sanitized = sanitized[: min(3500, MAX_SNIPPET_CHARS - total_snippet_chars)]
                if sanitized.strip():
                    snippets.append({"path": relative, "content": sanitized})
                    total_snippet_chars += len(sanitized)

        summary = {
            "schema_version": "1.0",
            "language_scope": ["Python"],
            "files_analyzed": len(files),
            "files": files,
            "top_imports": [
                {"name": name, "file_count": count}
                for name, count in sorted(import_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:50]
            ],
            "total_route_handlers": sum(item["route_count"] for item in files),
            "environment_variable_names": sorted({
                key for item in files for key in item["environment_keys"]
            }),
            "warnings": warnings,
            "policy": {
                "source_executed": False,
                "modules_imported": False,
                "source_modified": False,
                "secret_values_in_report": False,
                "external_source_sharing": "disabled unless explicitly enabled",
            },
        }
        summary["_ai_context"] = snippets
        return summary
