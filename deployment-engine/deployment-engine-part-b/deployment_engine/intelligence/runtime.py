
from __future__ import annotations

from pathlib import Path
from typing import Any
import json


READ_LIMIT = 2 * 1024 * 1024


class RuntimeDetector:
    """Infer build/runtime requirements and likely application entry points."""

    def detect(
        self,
        root: Path,
        scan: dict[str, Any],
        technology: dict[str, Any],
    ) -> dict[str, Any]:
        root = root.resolve(strict=True)
        paths = {
            str(item.get("path", "")).casefold()
            for item in scan.get("files", [])
        }
        basenames = {Path(path).name for path in paths}

        build_runtimes: set[str] = set()
        application_runtimes: set[str] = set()
        entry_points: list[dict[str, str]] = []
        commands: list[dict[str, str]] = []
        warnings: list[str] = []

        languages = {
            item["name"] for item in technology.get("languages", [])
        }

        if "Python" in languages:
            application_runtimes.add("Python")
            build_runtimes.add("Python")

        if "JavaScript" in languages or "TypeScript" in languages:
            application_runtimes.add("Node.js")
            build_runtimes.add("Node.js")

        if "PHP" in languages:
            application_runtimes.add("PHP")

        if "Java" in languages or "Kotlin" in languages:
            application_runtimes.add("JVM")

        if "C#" in languages:
            application_runtimes.add(".NET")

        if "Go" in languages:
            build_runtimes.add("Go")
            application_runtimes.add("Go")

        if "Ruby" in languages:
            application_runtimes.add("Ruby")

        if "Cargo.toml" in basenames:
            build_runtimes.add("Rust")
            application_runtimes.add("Rust")

        if "composer.json" in basenames:
            commands.append({
                "type": "dependency_install",
                "command": "composer install",
                "status": "suggested_not_executed",
            })

        if "package.json" in basenames:
            package_json = self._read_json(root, paths, "package.json")
            if package_json is not None:
                scripts = package_json.get("scripts", {})
                if isinstance(scripts, dict):
                    for name in ("build", "start", "dev", "test"):
                        value = scripts.get(name)
                        if isinstance(value, str):
                            commands.append({
                                "type": f"npm_script:{name}",
                                "command": f"npm run {name}",
                                "declared_script": value,
                                "status": "suggested_not_executed",
                            })

                if isinstance(scripts, dict) and "start" in scripts:
                    entry_points.append({
                        "type": "package_script",
                        "path": "package.json",
                        "value": "npm run start",
                    })

        if "manage.py" in basenames:
            entry_points.append({
                "type": "framework_marker",
                "path": self._find_path(paths, "manage.py"),
                "value": "Django management entry point",
            })

        if "artisan" in basenames:
            entry_points.append({
                "type": "framework_marker",
                "path": self._find_path(paths, "artisan"),
                "value": "Laravel CLI entry point",
            })

        if "main.py" in basenames:
            entry_points.append({
                "type": "filename_convention",
                "path": self._find_path(paths, "main.py"),
                "value": "Possible Python entry point",
            })

        if "app.py" in basenames:
            entry_points.append({
                "type": "filename_convention",
                "path": self._find_path(paths, "app.py"),
                "value": "Possible Python entry point",
            })

        if "index.js" in basenames:
            entry_points.append({
                "type": "filename_convention",
                "path": self._find_path(paths, "index.js"),
                "value": "Possible Node.js entry point",
            })

        if "index.ts" in basenames:
            entry_points.append({
                "type": "filename_convention",
                "path": self._find_path(paths, "index.ts"),
                "value": "Possible TypeScript entry point",
            })

        if not entry_points:
            warnings.append("No reliable application entry point was identified.")

        if len(application_runtimes) > 1:
            warnings.append(
                "Multiple application runtimes were detected; deployment roles need review."
            )

        return {
            "schema_version": "1.0",
            "build_runtimes": sorted(build_runtimes),
            "application_runtimes": sorted(application_runtimes),
            "entry_points": entry_points,
            "suggested_commands": commands,
            "entry_point_confidence": (
                "low" if any(
                    item["type"] == "filename_convention"
                    for item in entry_points
                ) else "medium" if entry_points else "unknown"
            ),
            "warnings": warnings,
            "policy": {
                "commands_executed": False,
                "source_modified": False,
            },
        }

    @staticmethod
    def _find_path(paths: set[str], basename: str) -> str:
        matches = sorted(
            path for path in paths
            if Path(path).name.casefold() == basename.casefold()
        )
        return matches[0] if matches else basename

    @staticmethod
    def _read_json(
        root: Path,
        paths: set[str],
        basename: str,
    ) -> dict[str, Any] | None:
        matches = sorted(
            path for path in paths
            if Path(path).name.casefold() == basename.casefold()
        )
        if not matches:
            return None

        path = root / matches[0]
        try:
            if path.stat().st_size > READ_LIMIT:
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
