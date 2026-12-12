from __future__ import annotations

from pathlib import Path
from typing import Any

from ..manifest import ManifestManager
from ..snapshot import SnapshotManager
from ..errors import DeploymentEngineError
from .ai import AIAnalyzer
from .architecture import ArchitectureAnalyzer
from .code_analyzer import CodeAnalyzer
from .dependencies import DependencyAnalyzer
from .detectors import TechnologyDetector
from .report import ReportWriter
from .runtime import RuntimeDetector
from .scanner import ProjectScanner
from .secrets import SecretScanner
from .services import ServiceDiscovery


class IntelligenceOrchestrator:
    """Run deterministic, read-only analysis against a verified Part A snapshot."""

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
        self.scanner = ProjectScanner(max_files=max_files, max_total_bytes=max_total_bytes)
        self.technology_detector = TechnologyDetector()
        self.dependency_analyzer = DependencyAnalyzer()
        self.runtime_detector = RuntimeDetector()
        self.service_discovery = ServiceDiscovery()
        self.secret_scanner = SecretScanner()
        self.code_analyzer = CodeAnalyzer()
        self.architecture_analyzer = ArchitectureAnalyzer()
        self.ai_analyzer = AIAnalyzer()
        self.report_writer = ReportWriter()

    def analyze(self, project_id: str) -> dict[str, Any]:
        manifest = self.manifests.read(project_id)
        snapshot_id = manifest.get("snapshot_id")
        if not isinstance(snapshot_id, str):
            raise DeploymentEngineError("Manifest does not contain a valid snapshot ID")

        try:
            if not self.snapshots.verify(snapshot_id):
                raise DeploymentEngineError(
                    "Snapshot integrity verification failed. Analysis stopped."
                )
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise DeploymentEngineError(f"Could not verify project snapshot: {exc}") from exc

        snapshot_root = (
            self.workspace / "snapshots" / snapshot_id / "source"
        ).resolve(strict=True)

        scan = self.scanner.scan(snapshot_root)
        secrets = self.secret_scanner.scan(snapshot_root, scan)
        technology = self.technology_detector.detect(snapshot_root, scan)
        dependencies = self.dependency_analyzer.analyze(snapshot_root, scan)
        runtime = self.runtime_detector.detect(snapshot_root, scan, technology)
        services = self.service_discovery.discover(scan, technology)

        code_result = self.code_analyzer.analyze(snapshot_root, scan, secrets)
        ai_context = code_result.pop("_ai_context", [])
        architecture = self.architecture_analyzer.analyze(
            technology, dependencies, runtime, code_result, services
        )

        # Re-check after reads to detect changes during analysis.
        try:
            if not self.snapshots.verify(snapshot_id):
                raise DeploymentEngineError(
                    "Snapshot changed during analysis. Report was not written."
                )
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise DeploymentEngineError(
                f"Could not re-verify project snapshot after analysis: {exc}"
            ) from exc

        warnings: list[str] = []
        for section in (
            scan, secrets, technology, dependencies, runtime,
            services, code_result, architecture,
        ):
            warnings.extend(section.get("warnings", []))

        report: dict[str, Any] = {
            "schema_version": "1.1",
            "project": {
                "project_id": project_id,
                "snapshot_id": snapshot_id,
                "source_hash": manifest.get("source_hash"),
                "snapshot_hash": manifest.get("snapshot_hash"),
            },
            "integrity": {
                "verified": True,
                "verified_before_analysis": True,
                "verified_after_analysis": True,
                "analysis_source": "part_a_verified_snapshot",
            },
            "technology": technology,
            "dependencies": dependencies,
            "runtime": runtime,
            "services": services,
            "secrets": secrets,
            "code_analysis": code_result,
            "architecture": architecture,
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
                "source_code_executed": False,
                "source_modules_imported": False,
            },
        }

        if self.enable_ai:
            report["ai_analysis"] = self.ai_analyzer.analyze(
                report, code_context=ai_context
            )

        destination = (
            self.workspace / "intelligence" / project_id / f"{snapshot_id}.json"
        )
        report["report_path"] = str(destination)
        self.report_writer.write(report, destination)
        return report
