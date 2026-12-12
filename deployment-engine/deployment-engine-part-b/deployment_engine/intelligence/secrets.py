from __future__ import annotations

from pathlib import Path
from typing import Any
import re


TEXT_SUFFIXES = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".json",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".php", ".rb", ".go", ".java", ".kt", ".cs", ".xml", ".properties",
    ".sh", ".bash", ".ps1", ".sql", ".md", ".txt",
}
MAX_FILE_BYTES = 1 * 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024
MAX_FINDINGS = 500

PATTERNS = (
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}")),
    ("credential_assignment", re.compile(
        r"""(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*["'][^"'\r\n]{6,}["']"""
    )),
    ("credential_assignment_unquoted", re.compile(
        r"(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*[^\s,;#]{8,}"
    )),
)


class SecretScanner:
    """Detect likely secrets without returning or logging their values."""

    def scan(self, root: Path, scan: dict[str, Any]) -> dict[str, Any]:
        root = root.resolve(strict=True)
        findings: list[dict[str, Any]] = []
        warnings: list[str] = []
        bytes_read = 0
        files_checked = 0
        seen: set[tuple[str, int, str]] = set()

        for item in scan.get("files", []):
            relative = str(item.get("path", ""))
            if not relative or Path(relative).is_absolute():
                warnings.append("Secret scan skipped an invalid file path.")
                continue
            path = root / relative
            suffix = path.suffix.casefold()

            # Filename-sensitive files are never opened.
            if item.get("sensitive") or suffix not in TEXT_SUFFIXES:
                continue

            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(root)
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
                warnings.append(f"Could not inspect file during secret scan: {relative}")
                continue

            if size > MAX_FILE_BYTES:
                warnings.append(f"Secret scan skipped oversized file: {relative}")
                continue
            if bytes_read + size > MAX_TOTAL_BYTES:
                warnings.append("Secret scan stopped at its total byte limit.")
                break

            try:
                content = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                warnings.append(f"Secret scan skipped unreadable text file: {relative}")
                continue

            bytes_read += size
            files_checked += 1

            for line_number, line in enumerate(content.splitlines(), start=1):
                for category, pattern in PATTERNS:
                    if pattern.search(line):
                        key = (relative, line_number, category)
                        if key not in seen:
                            seen.add(key)
                            findings.append({
                                "path": relative,
                                "line": line_number,
                                "category": category,
                                "confidence": "high" if category != "credential_assignment_unquoted" else "medium",
                            })
                        break
                if len(findings) >= MAX_FINDINGS:
                    warnings.append("Secret scan reached its finding limit.")
                    break
            if len(findings) >= MAX_FINDINGS:
                break

        return {
            "schema_version": "1.0",
            "findings": findings,
            "finding_count": len(findings),
            "files_checked": files_checked,
            "bytes_scanned": bytes_read,
            "warnings": warnings,
            "policy": {
                "secret_values_included": False,
                "sensitive_filename_contents_read": False,
                "source_modified": False,
            },
        }
