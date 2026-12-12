from pathlib import Path
from deployment_engine.manifest import ManifestManager
from deployment_engine.service import IntakeService
from deployment_engine.snapshot import SnapshotManager


def test_full_intake_flow(sample_project: Path, workspace: Path):
    result = IntakeService(workspace).receive_project(sample_project)
    assert result["status"] == "received"
    assert result["file_count"] == 3
    manifest = ManifestManager(workspace).read(result["project_id"])
    assert manifest["snapshot_id"] == result["snapshot_id"]
    assert SnapshotManager(workspace).verify(result["snapshot_id"])


import pytest
from deployment_engine.errors import ManifestError, SnapshotError


def test_manifest_rejects_path_traversal(workspace: Path):
    with pytest.raises(ManifestError):
        ManifestManager(workspace).read("../../outside")


def test_snapshot_rejects_path_traversal(workspace: Path):
    with pytest.raises(SnapshotError):
        SnapshotManager(workspace).verify("../../outside")
