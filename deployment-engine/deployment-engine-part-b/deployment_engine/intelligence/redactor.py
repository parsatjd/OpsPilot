from __future__ import annotations

import re


REDACTION_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]{12,}"),
    re.compile(
        r"""(?i)(\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*)(["'])[^"'\r\n]{6,}(["'])"""
    ),
    re.compile(
        r"(?i)(\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*)[^\s,;#]{8,}"
    ),
)


def redact_text(text: str) -> tuple[str, int]:
    """Return sanitized text and the number of replacements."""
    count = 0
    result = text
    for pattern in REDACTION_PATTERNS:
        result, changed = pattern.subn(
            lambda match: (
                match.group(1) + match.group(2) + "<REDACTED>" + match.group(3)
                if pattern.groups == 3
                else match.group(1) + "<REDACTED>"
                if pattern.groups == 1
                else "<REDACTED>"
            ),
            result,
        )
        count += changed
    return result, count
