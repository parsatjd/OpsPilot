from __future__ import annotations

from typing import Any


class ArchitectureAnalyzer:
    """Produce cautious architecture hints from static code evidence."""

    def analyze(
        self,
        technology: dict[str, Any],
        dependencies: dict[str, Any],
        runtime: dict[str, Any],
        code_analysis: dict[str, Any],
        services: dict[str, Any],
    ) -> dict[str, Any]:
        imports = {item["name"] for item in code_analysis.get("top_imports", [])}
        frameworks = {item["name"] for item in technology.get("frameworks", [])}
        components: list[dict[str, Any]] = []
        evidence: list[str] = []

        if frameworks & {"FastAPI", "Flask", "Django"} or imports & {"fastapi", "flask", "django"}:
            components.append({
                "role": "python_web_application",
                "deployment_unit_candidate": True,
                "confidence": "medium",
            })
            evidence.append("Python web framework import or manifest marker")

        if frameworks & {"React", "Vue", "Next.js", "Nuxt"}:
            components.append({
                "role": "javascript_frontend",
                "deployment_unit_candidate": True,
                "confidence": "medium",
            })
            evidence.append("Frontend framework manifest marker")

        if imports & {"celery", "rq", "dramatiq"}:
            components.append({
                "role": "background_worker_candidate",
                "deployment_unit_candidate": None,
                "confidence": "medium",
            })
            evidence.append("Background-job library import")

        if imports & {"sqlalchemy", "psycopg", "pymysql", "mysql", "motor", "pymongo", "redis"}:
            components.append({
                "role": "database_client_usage",
                "deployment_unit_candidate": False,
                "confidence": "medium",
            })
            evidence.append("Database client library import; database server is not confirmed")

        if not components:
            components.append({
                "role": "application_structure_unknown",
                "deployment_unit_candidate": None,
                "confidence": "low",
            })

        return {
            "schema_version": "1.0",
            "components": components,
            "evidence": evidence,
            "service_directory_hints": services.get("services", []),
            "deployment_unit_count": None,
            "warnings": [
                "Static evidence does not prove that a component can be deployed independently.",
                "Database client usage does not prove that a database server is bundled with the project.",
            ],
            "policy": {
                "automatic_container_split": False,
                "dockerfile_generated": False,
                "commands_executed": False,
            },
        }
