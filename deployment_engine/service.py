from __future__ import annotations

from pathlib import Path
import shutil

from .manifest import ManifestManager
from .models import ProjectManifest, utc_now
from .receiver import ProjectReceiver
from .snapshot import SnapshotManager
from .validator import ProjectValidator


class IntakeService:
    """Coordinates A1-A4. A success manifest is written only after all steps pass."""

    def __init__(self, workspace: Path, limits=None) -> None:
        self.workspace = workspace.expanduser().resolve()
        self.receiver = ProjectReceiver(self.workspace, limits)
        self.validator = ProjectValidator(limits)
        self.snapshots = SnapshotManager(self.workspace)
        self.manifests = ManifestManager(self.workspace)

    def receive_project(self, source: Path) -> dict:
        project_id, received_path, source_kind = self.receiver.receive(source)
        snapshot_id = None
        try:
            report = self.validator.validate(received_path)
            snapshot_id, snapshot_path, snapshot_hash, _ = self.snapshots.create(received_path)

            manifest = ProjectManifest(
                schema_version=self.manifests.SCHEMA_VERSION,
                project_id=project_id,
                snapshot_id=snapshot_id,
                created_at=utc_now(),
                source_kind=source_kind,
                source_name=source.name,
                source_file_count=report.file_count,
                source_total_bytes=report.total_bytes,
                source_hash=snapshot_hash,
                snapshot_hash=snapshot_hash,
                status="received",
                validation=report.to_dict(),
                sensitive_paths=report.sensitive_paths,
            )
            manifest_path = self.manifests.write(manifest)
            return {
                "project_id": project_id,
                "snapshot_id": snapshot_id,
                "received_path": str(received_path),
                "snapshot_path": str(snapshot_path),
                "manifest_path": str(manifest_path),
                "source_hash": snapshot_hash,
                "file_count": report.file_count,
                "total_bytes": report.total_bytes,
                "sensitive_paths": report.sensitive_paths,
                "status": "received",
            }
        except Exception:
            if snapshot_id is not None:
                snapshot_root = self.workspace / "snapshots" / snapshot_id
                shutil.rmtree(snapshot_root, ignore_errors=True)
            manifest_path = self.workspace / "projects" / project_id / "manifest.json"
            manifest_path.unlink(missing_ok=True)
            raise
