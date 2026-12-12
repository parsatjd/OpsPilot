
from pathlib import Path

from deployment_engine.intelligence.scanner import ProjectScanner
from deployment_engine.intelligence.detectors import TechnologyDetector
from deployment_engine.intelligence.dependencies import DependencyAnalyzer
from deployment_engine.intelligence.runtime import RuntimeDetector
from deployment_engine.intelligence.services import ServiceDiscovery


def test_scanner_detects_files_and_sensitive_names(tmp_path: Path):
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=value", encoding="utf-8")

    result = ProjectScanner().scan(tmp_path)

    assert result["statistics"]["file_count"] == 2
    assert ".env" in result["sensitive_paths"]


def test_technology_detector_detects_python(tmp_path: Path):
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")

    scan = ProjectScanner().scan(tmp_path)
    result = TechnologyDetector().detect(tmp_path, scan)

    assert result["primary_language"] == "Python"


def test_dependency_analyzer_reads_requirements(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.0\nfastapi>=0.100\n",
        encoding="utf-8",
    )

    scan = ProjectScanner().scan(tmp_path)
    result = DependencyAnalyzer().analyze(tmp_path, scan)

    assert result["dependency_count"] == 2
    assert "python" in result["ecosystems"]


def test_runtime_detector_finds_python_entrypoint(tmp_path: Path):
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")

    scan = ProjectScanner().scan(tmp_path)
    technology = TechnologyDetector().detect(tmp_path, scan)
    result = RuntimeDetector().detect(tmp_path, scan, technology)

    assert "Python" in result["application_runtimes"]
    assert result["entry_points"]


def test_service_discovery_does_not_assume_database(tmp_path: Path):
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "main.py").write_text(
        "print('api')",
        encoding="utf-8",
    )

    scan = ProjectScanner().scan(tmp_path)
    technology = TechnologyDetector().detect(tmp_path, scan)
    result = ServiceDiscovery().discover(scan, technology)

    assert result["database"]["detected"] is False
    assert result["services"][0]["role"] == "backend"
