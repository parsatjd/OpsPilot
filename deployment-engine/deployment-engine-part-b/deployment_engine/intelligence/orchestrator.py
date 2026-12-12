
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..manifest import ManifestManager
from ..snapshot import SnapshotManager
from ..errors import DeploymentEngineError
from .ai import AIAnalyzer
from .dependencies import DependencyAnalyzer
from .detectors import TechnologyDetector
from .errors import ScanError
from .report import ReportWriter
from .runtime import RuntimeDetector
from .scanner import ProjectScanner
from .services import ServiceDiscovery


class IntelligenceOrchestrator:
    """Run Part B against a verified Part A snapshot."""

    def __init__(
        self,
        workspace: Path,
        enable_ai: bool = True,
        max_files: int = 20_000,
        max_total_bytes: int = 1_073_741_824,
    ) -> None:
        self.workspace = workspace.expanduser().resolve()
        self.enable_ai = enable_ai

        self.manifests = ManifestManager(self.workspace)
        self.snapshots = SnapshotManager(self.workspace)

        self.scanner = ProjectScanner(
            max_files=max_files,
            max_total_bytes=max_total_bytes,
        )
        self.technology_detector = TechnologyDetector()
        self.dependency_analyzer = DependencyAnalyzer()
        self.runtime_detector = RuntimeDetector()
        self.service_discovery = ServiceDiscovery()
        self.ai_analyzer = AIAnalyzer()
        self.report_writer = ReportWriter()

    def analyze(self, project_id: str) -> dict[str, Any]:
        manifest = self.manifests.read(project_id)
        snapshot_id = manifest.get("snapshot_id")

        if not isinstance(snapshot_id, str):
            raise DeploymentEngineError(
                "Manifest does not contain a valid snapshot ID"
            )

        try:
            verified = self.snapshots.verify(snapshot_id)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise DeploymentEngineError(
                f"Could not verify project snapshot: {exc}"
            ) from exc

        if not verified:
            raise DeploymentEngineError(
                "Snapshot integrity verification failed. Analysis stopped."
            )

        snapshot_root = (
            self.workspace / "snapshots" / snapshot_id / "source"
        ).resolve(strict=True)

        scan = self.scanner.scan(snapshot_root)
        technology = self.technology_detector.detect(snapshot_root, scan)
        dependencies = self.dependency_analyzer.analyze(snapshot_root, scan)
        runtime = self.runtime_detector.detect(
            snapshot_root,
            scan,
            technology,
        )
        services = self.service_discovery.discover(scan, technology)

        warnings = []
        for section in (scan, technology, dependencies, runtime, services):
            warnings.extend(section.get("warnings", []))

        report: dict[str, Any] = {
            "schema_version": "1.0",
            "project": {
                "project_id": project_id,
                "snapshot_id": snapshot_id,
                "source_hash": manifest.get("source_hash"),
                "snapshot_hash": manifest.get("snapshot_hash"),
            },
            "integrity": {
                "verified": True,
                "analysis_source": "part_a_immutable_snapshot",
            },
            "technology": technology,
            "dependencies": dependencies,
            "runtime": runtime,
            "services": services,
            "scan": scan,
            "ai_analysis": {
                "enabled": False,
                "status": "disabled_by_configuration",
                "suggestions": [],
            },
            "warnings": sorted(set(warnings)),
            "handoff": {
                "target": "Part C - Build Planning & Execution",
                "ready_for_automated_build": False,
                "reason": (
                    "Part C must validate the analysis and build plan "
                    "before any build operation."
                ),
            },
            "policy": {
                "original_source_modified": False,
                "snapshot_modified": False,
                "commands_executed": False,
                "dependencies_installed": False,
                "dockerfile_generated": False,
            },
        }

        if self.enable_ai:
            report["ai_analysis"] = self.ai_analyzer.analyze(report)

        destination = (
            self.workspace
            / "intelligence"
            / project_id
            / f"{snapshot_id}.json"
        )

        report["report_path"] = str(destination)
        self.report_writer.write(report, destination)

        return report
