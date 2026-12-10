from __future__ import annotations

from pathlib import Path
import os
import shutil
import stat
import zipfile

from .errors import IntakeError
from .fs_utils import safe_relative_path
from .models import IntakeLimits, new_id


class ProjectReceiver:
    """Copy a directory or safely extract a ZIP into the intake workspace."""

    def __init__(self, workspace: Path, limits: IntakeLimits | None = None) -> None:
        self.workspace = workspace.expanduser().resolve()
        self.limits = limits or IntakeLimits()

    def receive(self, source: Path) -> tuple[str, Path, str]:
        source = source.expanduser().resolve(strict=True)
        if source.is_dir():
            kind = "directory"
        elif source.is_file() and source.suffix.lower() == ".zip":
            kind = "zip"
        else:
            raise IntakeError("Source must be a directory or a .zip file")

        # Prevent the intake destination from being created inside the source tree.
        incoming_root = self.workspace / "incoming"
        if self._is_relative_to(incoming_root, source):
            raise IntakeError("Workspace/incoming must not be inside the source directory")

        project_id = new_id("prj")
        project_root = incoming_root / project_id
        destination = project_root / "source"
        project_root.parent.mkdir(parents=True, exist_ok=True)

        try:
            if kind == "directory":
                self._copy_directory(source, destination)
            else:
                self._extract_zip(source, destination)
            return project_id, destination, kind
        except Exception:
            shutil.rmtree(project_root, ignore_errors=True)
            raise

    @staticmethod
    def _is_relative_to(path: Path, parent: Path) -> bool:
        try:
            path.resolve().relative_to(parent.resolve())
            return True
        except ValueError:
            return False

    def _copy_directory(self, source: Path, destination: Path) -> None:
        count = 0
        total = 0
        destination.mkdir(parents=True, exist_ok=False)

        for current, dirs, files in os.walk(source, topdown=True, followlinks=False):
            current_path = Path(current)
            for name in list(dirs):
                candidate = current_path / name
                if candidate.is_symlink():
                    raise IntakeError(
                        f"Symbolic links are not accepted: {candidate.relative_to(source)}"
                    )

            relative_dir = current_path.relative_to(source)
            target_dir = destination / relative_dir
            target_dir.mkdir(parents=True, exist_ok=True)

            for name in files:
                candidate = current_path / name
                if candidate.is_symlink():
                    raise IntakeError(
                        f"Symbolic links are not accepted: {candidate.relative_to(source)}"
                    )
                if not candidate.is_file():
                    raise IntakeError(
                        f"Special file is not accepted: {candidate.relative_to(source)}"
                    )

                size = candidate.stat().st_size
                count += 1
                total += size
                self._check_limits(count, total, size, str(candidate.relative_to(source)))

                target = target_dir / name
                with candidate.open("rb") as source_stream, target.open("xb") as target_stream:
                    copied = 0
                    while chunk := source_stream.read(1024 * 1024):
                        copied += len(chunk)
                        if copied > self.limits.max_file_bytes:
                            raise IntakeError(f"File grew beyond size limit: {candidate.name}")
                        target_stream.write(chunk)
                if copied != size:
                    raise IntakeError(f"Source file changed while being copied: {candidate.name}")

    def _extract_zip(self, archive: Path, destination: Path) -> None:
        destination.mkdir(parents=True, exist_ok=False)
        count = 0
        declared_total = 0
        actual_total = 0
        seen_files: set[str] = set()

        try:
            with zipfile.ZipFile(archive) as zip_file:
                for info in zip_file.infolist():
                    relative = safe_relative_path(info.filename)
                    normalized_name = relative.as_posix().casefold()
                    unix_mode = (info.external_attr >> 16) & 0xFFFF
                    file_type = stat.S_IFMT(unix_mode)

                    if file_type == stat.S_IFLNK:
                        raise IntakeError(f"Symbolic link in ZIP is not accepted: {info.filename}")
                    if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                        raise IntakeError(f"Special file in ZIP is not accepted: {info.filename}")
                    if info.flag_bits & 0x1:
                        raise IntakeError("Encrypted ZIP entries are not supported")

                    target = destination.joinpath(*relative.parts)
                    if not self._is_relative_to(target, destination):
                        raise IntakeError(f"Archive path escapes destination: {info.filename}")

                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue

                    if normalized_name in seen_files:
                        raise IntakeError(f"Duplicate ZIP file path: {info.filename}")
                    seen_files.add(normalized_name)

                    count += 1
                    declared_total += info.file_size
                    self._check_limits(count, declared_total, info.file_size, info.filename)

                    if info.file_size and info.compress_size == 0:
                        raise IntakeError(f"Invalid compressed size: {info.filename}")
                    if info.compress_size and info.file_size / info.compress_size > self.limits.max_zip_ratio:
                        raise IntakeError(f"Suspicious ZIP compression ratio: {info.filename}")

                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zip_file.open(info, "r") as source_stream, target.open("xb") as target_stream:
                        copied = 0
                        while chunk := source_stream.read(1024 * 1024):
                            copied += len(chunk)
                            actual_total += len(chunk)
                            if copied > self.limits.max_file_bytes:
                                raise IntakeError(f"File exceeds size limit: {info.filename}")
                            if actual_total > self.limits.max_total_bytes:
                                raise IntakeError("Extracted data exceeds total-size limit")
                            target_stream.write(chunk)
                        if copied != info.file_size:
                            raise IntakeError(f"ZIP entry size mismatch: {info.filename}")
        except zipfile.BadZipFile as exc:
            raise IntakeError("The ZIP archive is invalid or corrupted") from exc
        except (OSError, RuntimeError) as exc:
            raise IntakeError(f"Could not safely extract ZIP archive: {exc}") from exc

    def _check_limits(self, count: int, total: int, file_size: int, name: str) -> None:
        if count > self.limits.max_files:
            raise IntakeError(f"Project exceeds file-count limit at: {name}")
        if file_size > self.limits.max_file_bytes:
            raise IntakeError(f"File exceeds per-file size limit: {name}")
        if total > self.limits.max_total_bytes:
            raise IntakeError(f"Project exceeds total-size limit at: {name}")
