from __future__ import annotations

from pathlib import Path
import os

from .errors import ValidationError
from .models import IntakeLimits, ValidationReport


SENSITIVE_EXACT_NAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "credentials.json",
    "service-account.json", "secrets.yml", "secrets.yaml",
}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".keystore"}
LARGE_FILE_DEFAULT = 50 * 1024 * 1024


def is_sensitive_name(filename: str) -> bool:
    lowered = filename.casefold()
    return (
        lowered.startswith(".env")
        or lowered in SENSITIVE_EXACT_NAMES
        or Path(lowered).suffix in SENSITIVE_SUFFIXES
    )


class ProjectValidator:
    """Read-only structural validation. File contents are never opened."""

    def __init__(
        self,
        limits: IntakeLimits | None = None,
        large_file_bytes: int = LARGE_FILE_DEFAULT,
    ) -> None:
        if large_file_bytes < 1:
            raise ValueError("large_file_bytes must be positive")
        self.limits = limits or IntakeLimits()
        self.large_file_bytes = large_file_bytes

    def validate(self, root: Path, raise_on_error: bool = True) -> ValidationReport:
        root = root.resolve(strict=True)
        if not root.is_dir():
            raise ValidationError("Project source must be a directory")

        count = 0
        total = 0
        directories = 0
        sensitive: list[str] = []
        large: list[dict[str, int | str]] = []
        warnings: list[str] = []
        errors: list[str] = []

        for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
            current_path = Path(current)
            safe_dirs = []
            for directory in dirs:
                path = current_path / directory
                if path.is_symlink():
                    errors.append(f"Symbolic link directory: {path.relative_to(root).as_posix()}")
                else:
                    safe_dirs.append(directory)
                    directories += 1
            dirs[:] = safe_dirs

            for filename in files:
                path = current_path / filename
                relative = path.relative_to(root).as_posix()
                if path.is_symlink():
                    errors.append(f"Symbolic link file: {relative}")
                    continue
                if not path.is_file():
                    errors.append(f"Special file: {relative}")
                    continue

                try:
                    size = path.stat().st_size
                except OSError:
                    errors.append(f"Could not inspect file metadata: {relative}")
                    continue

                count += 1
                total += size
                if count > self.limits.max_files:
                    errors.append("Project exceeds file-count limit")
                    break
                if size > self.limits.max_file_bytes:
                    errors.append(f"File exceeds per-file size limit: {relative}")
                if total > self.limits.max_total_bytes:
                    errors.append("Project exceeds total-size limit")
                    break

                if is_sensitive_name(filename):
                    sensitive.append(relative)
                if size > self.large_file_bytes:
                    large.append({"path": relative, "size_bytes": size})

        if count == 0:
            errors.append("Project contains no files")
        if sensitive:
            warnings.append("Potential secret-bearing files were found; contents were not read.")
        if large:
            warnings.append("Large files were found; review whether they belong in the build context.")

        report = ValidationReport(
            valid=not errors,
            file_count=count,
            total_bytes=total,
            directories=directories,
            sensitive_paths=sorted(sensitive),
            large_files=sorted(large, key=lambda item: str(item["path"])),
            warnings=warnings,
            errors=errors,
        )
        if errors and raise_on_error:
            raise ValidationError("; ".join(errors))
        return report
