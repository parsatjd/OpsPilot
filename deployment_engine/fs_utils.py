from __future__ import annotations

from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import tempfile

from .errors import IntakeError


def safe_relative_path(raw_name: str) -> PurePosixPath:
    if not raw_name or "\x00" in raw_name:
        raise IntakeError("Archive contains an empty or invalid path")

    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("//"):
        raise IntakeError(f"Unsafe archive path: {raw_name!r}")

    parts = normalized.rstrip("/").split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise IntakeError(f"Unsafe archive path: {raw_name!r}")
    if ":" in parts[0]:
        raise IntakeError(f"Drive-qualified archive path is not accepted: {raw_name!r}")

    return PurePosixPath(*parts)


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def hash_file_map(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for directory in list(dirs):
            path = current_path / directory
            if path.is_symlink():
                raise IntakeError(f"Symbolic link found in snapshot: {path.relative_to(root)}")
        for filename in files:
            path = current_path / filename
            if path.is_symlink():
                raise IntakeError(f"Symbolic link found in snapshot: {path.relative_to(root)}")
            if not path.is_file():
                raise IntakeError(f"Special file found in snapshot: {path.relative_to(root)}")
            result[path.relative_to(root).as_posix()] = sha256_file(path)
    return dict(sorted(result.items()))


def hash_map_digest(file_hashes: dict[str, str]) -> str:
    payload = json.dumps(file_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def atomic_write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
