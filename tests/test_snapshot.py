from pathlib import Path
from deployment_engine.errors import SnapshotError
from deployment_engine.snapshot import SnapshotManager


def test_snapshot_is_independent_and_verifiable(sample_project: Path, workspace: Path):
    manager = SnapshotManager(workspace)
    snapshot_id, snapshot_path, digest, hashes = manager.create(sample_project)
    assert manager.verify(snapshot_id)
    assert (snapshot_path / "README.md").read_text(encoding="utf-8") == "sample project"

    (sample_project / "README.md").write_text("changed original", encoding="utf-8")
    assert manager.verify(snapshot_id)
    assert digest
    assert hashes


def test_snapshot_tampering_is_detected(sample_project: Path, workspace: Path):
    manager = SnapshotManager(workspace)
    snapshot_id, snapshot_path, _, _ = manager.create(sample_project)
    readme = snapshot_path / "README.md"
    readme.chmod(0o644)
    readme.write_text("tampered", encoding="utf-8")
    assert not manager.verify(snapshot_id)
