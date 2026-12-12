
from __future__ import annotations

from pathlib import Path
from typing import Any


FRONTEND_MARKERS = {
    "frontend", "front-end", "client", "web", "ui",
}
BACKEND_MARKERS = {
    "backend", "back-end", "api", "server",
}
WORKER_MARKERS = {
    "worker", "workers", "queue", "jobs", "tasks",
}
DATABASE_MARKERS = {
    "postgres", "postgresql", "mysql", "mariadb",
    "mongodb", "redis", "database", "db",
}


class ServiceDiscovery:
    """Conservative discovery of possible independently deployable services."""

    def discover(
        self,
        scan: dict[str, Any],
        technology: dict[str, Any],
    ) -> dict[str, Any]:
        directories = scan.get("directories", [])
        files = scan.get("files", [])

        services: list[dict[str, Any]] = []
        warnings: list[str] = []

        root_files = [
            item for item in files
            if item.get("parent") in ("", ".")
        ]

        root_names = {
            Path(str(item.get("path", ""))).name.casefold()
            for item in root_files
        }

        compose_files = [
            str(item["path"])
            for item in files
            if Path(str(item.get("path", ""))).name.casefold()
            in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
        ]

        if compose_files:
            warnings.append(
                "Compose configuration found. Service definitions require separate parsing."
            )

        for directory in directories:
            path = str(directory.get("path", ""))
            name = str(directory.get("name", "")).casefold()

            role = self._role(name)
            if role is None:
                continue

            services.append({
                "name": Path(path).name,
                "path": path,
                "role": role,
                "detection": "directory_name",
                "confidence": "low",
                "independently_deployable": None,
            })

        if "package.json" in root_names:
            has_frontend = any(
                item["role"] == "frontend" for item in services
            )
            if not has_frontend and any(
                item["name"] in {"React", "Vue", "Next.js", "Nuxt"}
                for item in technology.get("frameworks", [])
            ):
                services.append({
                    "name": "root-application",
                    "path": ".",
                    "role": "frontend_or_node_application",
                    "detection": "root_manifest_and_framework",
                    "confidence": "medium",
                    "independently_deployable": None,
                })

        if "composer.json" in root_names and not services:
            services.append({
                "name": "root-php-application",
                "path": ".",
                "role": "backend_or_web_application",
                "detection": "root_manifest",
                "confidence": "low",
                "independently_deployable": None,
            })

        if not services:
            warnings.append(
                "No separate service boundaries could be identified from directory names."
            )

        return {
            "schema_version": "1.0",
            "services": services,
            "compose_files": sorted(compose_files),
            "external_dependencies": [],
            "database": {
                "detected": False,
                "bundled_with_project": False,
                "note": (
                    "Database presence is not inferred from connection settings. "
                    "No database service has been confirmed."
                ),
            },
            "warnings": warnings,
            "policy": {
                "service_boundaries_are_heuristic": True,
                "automatic_service_splitting": False,
            },
        }

    @staticmethod
    def _role(name: str) -> str | None:
        if name in FRONTEND_MARKERS:
            return "frontend"
        if name in BACKEND_MARKERS:
            return "backend"
        if name in WORKER_MARKERS:
            return "worker"
        if name in DATABASE_MARKERS:
            return "possible_database_service"
        return None
