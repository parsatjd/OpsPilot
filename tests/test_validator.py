from pathlib import Path
from deployment_engine.models import IntakeLimits
from deployment_engine.validator import ProjectValidator


def test_detects_sensitive_filename(sample_project: Path):
    (sample_project / ".env.production.local").write_text(
        "DO_NOT_READ=secret", encoding="utf-8"
    )
    report = ProjectValidator().validate(sample_project)
    assert report.valid
    assert ".env.production.local" in report.sensitive_paths
    assert "DO_NOT_READ" not in str(report.to_dict())


def test_empty_project_is_invalid(tmp_path: Path):
    empty = tmp_path / "empty"
    empty.mkdir()
    report = ProjectValidator().validate(empty, raise_on_error=False)
    assert not report.valid
    assert "Project contains no files" in report.errors


def test_enforces_file_count_limit(sample_project: Path):
    limits = IntakeLimits(max_files=1, max_total_bytes=10_000, max_file_bytes=10_000)
    report = ProjectValidator(limits).validate(sample_project, raise_on_error=False)
    assert not report.valid
    assert any("file-count" in error for error in report.errors)
