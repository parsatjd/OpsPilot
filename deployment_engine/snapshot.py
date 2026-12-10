from __future__ import annotations

from pathlib import Path
import re
import shutil

from .errors import SnapshotError
from .fs_utils import hash_file_map, hash_map_digest, atomic_write_json
from .models import new_id


class SnapshotManager:
    """Create independent source snapshots and verify them later."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace.expanduser().resolve()

    def create(self, source: Path) -> tuple[str, Path, str, dict[str, str]]:
        source = source.resolve(strict=True)
        if not source.is_dir():
            raise SnapshotError("Snapshot source must be a directory")

        before = hash_file_map(source)
        snapshot_id = new_id("snp")
        snapshot_root = self.workspace / "snapshots" / snapshot_id
        snapshot_source = snapshot_root / "source"
        snapshot_root.mkdir(parents=True, exist_ok=False)

        try:
            shutil.copytree(source, snapshot_source, symlinks=False)
            after_source = hash_file_map(source)
            copied = hash_file_map(snapshot_source)

            if before != after_source:
                raise SnapshotError("Source changed while snapshot was being created")
            if before != copied:
                raise SnapshotError("Snapshot content does not match source")

            atomic_write_json(snapshot_root / "hashes.json", {
                "schema_version": "1.0",
                "snapshot_id": snapshot_id,
                "file_hashes": copied,
                "snapshot_hash": hash_map_digest(copied),
            })
            self._make_read_only(snapshot_source)
            return snapshot_id, snapshot_source, hash_map_digest(copied), copied
        except Exception:
            shutil.rmtree(snapshot_root, ignore_errors=True)
            raise

    def verify(self, snapshot_id: str) -> bool:
        if not re.fullmatch(r"snp_[0-9a-f]{16}", snapshot_id):
            raise SnapshotError("Invalid snapshot ID")
        snapshot_root = self.workspace / "snapshots" / snapshot_id
        source = snapshot_root / "source"
        hashes_path = snapshot_root / "hashes.json"
        if not source.is_dir() or not hashes_path.is_file():
            raise SnapshotError("Snapshot or hash record does not exist")

        import json
        expected = json.loads(hashes_path.read_text(encoding="utf-8"))
        actual_map = hash_file_map(source)
        return (
            actual_map == expected["file_hashes"]
            and hash_map_digest(actual_map) == expected["snapshot_hash"]
        )

    @staticmethod
    def _make_read_only(root: Path) -> None:
        # Best-effort guardrail. This is not a security boundary.
        for path in [root, *root.rglob("*")]:
            try:
                if path.is_dir():
                    path.chmod(0o555)
                elif path.is_file():
                    path.chmod(0o444)
            except OSError:
                pass
