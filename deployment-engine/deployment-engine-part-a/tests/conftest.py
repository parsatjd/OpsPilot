from pathlib import Path
import pytest


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    return tmp_path / "workspace"


@pytest.fixture
def sample_project(tmp_path: Path) -> Path:
    root = tmp_path / "sample"
    (root / "backend").mkdir(parents=True)
    (root / "frontend").mkdir()
    (root / "backend" / "composer.json").write_text('{"require":{}}', encoding="utf-8")
    (root / "frontend" / "package.json").write_text('{"scripts":{"build":"vite build"}}', encoding="utf-8")
    (root / "README.md").write_text("sample project", encoding="utf-8")
    return root
