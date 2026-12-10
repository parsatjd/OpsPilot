from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import uuid


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


@dataclass(frozen=True)
class IntakeLimits:
    max_files: int = 20_000
    max_total_bytes: int = 1_073_741_824  # 1 GiB
    max_file_bytes: int = 268_435_456     # 256 MiB
    max_zip_ratio: float = 200.0

    def __post_init__(self) -> None:
        if self.max_files < 1:
            raise ValueError("max_files must be positive")
        if self.max_total_bytes < 1 or self.max_file_bytes < 1:
            raise ValueError("byte limits must be positive")
        if self.max_zip_ratio <= 0:
            raise ValueError("max_zip_ratio must be positive")


@dataclass
class ValidationReport:
    valid: bool
    file_count: int
    total_bytes: int
    directories: int
    sensitive_paths: list[str] = field(default_factory=list)
    large_files: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProjectManifest:
    schema_version: str
    project_id: str
    snapshot_id: str
    created_at: str
    source_kind: str
    source_name: str
    source_file_count: int
    source_total_bytes: int
    source_hash: str
    snapshot_hash: str
    status: str
    validation: dict[str, Any]
    sensitive_paths: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
