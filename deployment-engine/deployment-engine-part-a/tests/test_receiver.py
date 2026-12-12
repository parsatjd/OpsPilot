from pathlib import Path
import zipfile
import pytest

from deployment_engine.errors import IntakeError
from deployment_engine.models import IntakeLimits
from deployment_engine.receiver import ProjectReceiver


def test_receive_directory(sample_project: Path, workspace: Path):
    project_id, received, kind = ProjectReceiver(workspace).receive(sample_project)
    assert project_id.startswith("prj_")
    assert kind == "directory"
    assert (received / "backend" / "composer.json").is_file()
    assert (sample_project / "README.md").is_file()


def test_receive_zip(sample_project: Path, workspace: Path, tmp_path: Path):
    archive = tmp_path / "project.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for path in sample_project.rglob("*"):
            if path.is_file():
                zf.write(path, path.relative_to(sample_project).as_posix())
    _, received, kind = ProjectReceiver(workspace).receive(archive)
    assert kind == "zip"
    assert (received / "frontend" / "package.json").is_file()


@pytest.mark.parametrize("bad_path", ["../outside.txt", "/absolute.txt", "C:/outside.txt", "a/../../escape"])
def test_reject_unsafe_zip_paths(workspace: Path, tmp_path: Path, bad_path: str):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(bad_path, "bad")
    with pytest.raises(IntakeError):
        ProjectReceiver(workspace).receive(archive)


def test_enforces_actual_extracted_size(workspace: Path, tmp_path: Path):
    archive = tmp_path / "oversized.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload.bin", b"x" * 100_000)
    limits = IntakeLimits(max_files=10, max_total_bytes=200_000, max_file_bytes=1_000)
    with pytest.raises(IntakeError):
        ProjectReceiver(workspace, limits).receive(archive)


def test_reject_workspace_inside_source(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('ok')", encoding="utf-8")
    workspace = source / "workspace"
    with pytest.raises(IntakeError):
        ProjectReceiver(workspace).receive(source)


def test_duplicate_zip_paths_rejected(workspace: Path, tmp_path: Path):
    archive = tmp_path / "duplicate.zip"
    with pytest.warns(UserWarning, match="Duplicate name"):
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("app.py", "one")
            zf.writestr("app.py", "two")
    with pytest.raises(IntakeError):
        ProjectReceiver(workspace).receive(archive)
