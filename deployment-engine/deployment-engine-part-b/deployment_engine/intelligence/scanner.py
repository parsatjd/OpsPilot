from __future__ import annotations

from pathlib import Path
from typing import Any
import os

from ..validator import is_sensitive_name
from .errors import ScanError


IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "node_modules",
    ".next",
    ".nuxt",
    ".turbo",
    "coverage",
}


class ProjectScanner:
    """Read-only scanner for an immutable project snapshot."""

    def __init__(
        self,
        max_files: int = 20_000,
        max_total_bytes: int = 1_073_741_824,
    ) -> None:
        if max_files < 1:
            raise ValueError("max_files must be positive")

        if max_total_bytes < 1:
            raise ValueError("max_total_bytes must be positive")

        self.max_files = max_files
        self.max_total_bytes = max_total_bytes

    def scan(self, root: Path) -> dict[str, Any]:
        root = root.expanduser().resolve(strict=True)

        if not root.is_dir():
            raise ScanError("Project snapshot must be a directory")

        files: list[dict[str, Any]] = []
        directories: list[dict[str, Any]] = []
        sensitive_paths: list[str] = []
        warnings: list[str] = []
        errors: list[str] = []

        total_bytes = 0
        file_count = 0

        def handle_walk_error(error: OSError) -> None:
            errors.append(
                f"Directory scan failed: {error.filename or str(error)}"
            )

        for current, dirnames, filenames in os.walk(
            root,
            topdown=True,
            followlinks=False,
            onerror=handle_walk_error,
        ):
            current_path = Path(current)

            dirnames.sort(key=str.casefold)
            filenames.sort(key=str.casefold)

            accepted_directories: list[str] = []

            for dirname in dirnames:
                directory_path = current_path / dirname
                relative_path = directory_path.relative_to(root).as_posix()

                if dirname in IGNORED_DIRECTORIES:
                    continue

                if directory_path.is_symlink():
                    warnings.append(
                        f"Symbolic link directory skipped: {relative_path}"
                    )
                    continue

                accepted_directories.append(dirname)

                directories.append({
                    "path": relative_path,
                    "name": dirname,
                    "hidden": dirname.startswith("."),
                })

            dirnames[:] = accepted_directories

            for filename in filenames:
                file_path = current_path / filename
                relative_path = file_path.relative_to(root).as_posix()

                if file_path.is_symlink():
                    warnings.append(
                        f"Symbolic link file skipped: {relative_path}"
                    )
                    continue

                if not file_path.is_file():
                    warnings.append(
                        f"Non-regular file skipped: {relative_path}"
                    )
                    continue

                try:
                    size = file_path.stat().st_size
                except OSError as exc:
                    errors.append(
                        f"Could not inspect {relative_path}: {exc}"
                    )
                    continue

                file_count += 1
                total_bytes += size

                if file_count > self.max_files:
                    raise ScanError(
                        f"Project exceeds scanner file limit "
                        f"({self.max_files})"
                    )

                if total_bytes > self.max_total_bytes:
                    raise ScanError(
                        "Project exceeds scanner total-size limit"
                    )

                sensitive = is_sensitive_name(filename)

                if sensitive:
                    sensitive_paths.append(relative_path)

                files.append({
                    "path": relative_path,
                    "name": filename,
                    "parent": file_path.parent.relative_to(root).as_posix(),
                    "suffix": file_path.suffix.casefold(),
                    "size_bytes": size,
                    "hidden": filename.startswith("."),
                    "sensitive": sensitive,
                })

        files.sort(key=lambda item: item["path"].casefold())
        directories.sort(key=lambda item: item["path"].casefold())

        if not files:
            warnings.append("No regular files were discovered.")

        return {
            "schema_version": "1.0",
            "root_name": root.name,
            "statistics": {
                "file_count": file_count,
                "directory_count": len(directories),
                "total_bytes": total_bytes,
                "sensitive_file_count": len(sensitive_paths),
            },
            "files": files,
            "directories": directories,
            "sensitive_paths": sorted(sensitive_paths),
            "warnings": warnings,
            "errors": errors,
        }