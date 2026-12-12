
from __future__ import annotations

from pathlib import Path
from typing import Any
import json


MANIFEST_LIMIT = 2 * 1024 * 1024

LANGUAGE_EXTENSIONS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".php": "PHP",
    ".java": "Java",
    ".kt": "Kotlin",
    ".cs": "C#",
    ".go": "Go",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".swift": "Swift",
    ".cpp": "C++",
    ".c": "C",
}

MANIFESTS = {
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "Pipfile",
    "Pipfile.lock",
    "composer.json",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Gemfile",
    "*.csproj",
}

FRAMEWORK_MARKERS = {
    "django": ("Django", {"manage.py"}),
    "flask": ("Flask", set()),
    "fastapi": ("FastAPI", set()),
    "express": ("Express", set()),
    "next": ("Next.js", set()),
    "nuxt": ("Nuxt", set()),
    "react": ("React", set()),
    "vue": ("Vue", set()),
    "laravel": ("Laravel", {"artisan"}),
    "symfony": ("Symfony", set()),
    "spring-boot": ("Spring Boot", set()),
    "gin-gonic/gin": ("Gin", set()),
    "fiber": ("Fiber", set()),
}


class TechnologyDetector:
    """Detect languages and frameworks from filenames and safe manifests."""

    def detect(self, root: Path, scan: dict[str, Any]) -> dict[str, Any]:
        root = root.resolve(strict=True)
        files = scan.get("files", [])

        language_counts: dict[str, int] = {}
        evidence: list[dict[str, str]] = []

        for item in files:
            suffix = str(item.get("suffix", "")).casefold()
            language = LANGUAGE_EXTENSIONS.get(suffix)
            if language:
                language_counts[language] = language_counts.get(language, 0) + 1
                evidence.append({
                    "type": "file_extension",
                    "path": str(item["path"]),
                    "value": language,
                })

        manifest_data: dict[str, Any] = {}
        manifest_paths: list[str] = []

        for item in files:
            relative = str(item.get("path", ""))
            name = Path(relative).name.casefold()

            if not self._is_manifest(name):
                continue

            path = root / relative
            if item.get("sensitive") or not path.is_file():
                continue

            manifest_paths.append(relative)

            if path.stat().st_size > MANIFEST_LIMIT:
                evidence.append({
                    "type": "manifest_skipped",
                    "path": relative,
                    "value": "Manifest exceeds read limit",
                })
                continue

            if name.endswith(".json"):
                try:
                    manifest_data[relative] = json.loads(
                        path.read_text(encoding="utf-8")
                    )
                except (OSError, UnicodeError, json.JSONDecodeError):
                    evidence.append({
                        "type": "manifest_parse_error",
                        "path": relative,
                        "value": "Could not parse JSON manifest",
                    })

        frameworks: dict[str, list[str]] = {}

        for relative, data in manifest_data.items():
            serialized = json.dumps(data, ensure_ascii=False).casefold()
            for marker, (display_name, marker_files) in FRAMEWORK_MARKERS.items():
                if marker in serialized:
                    frameworks.setdefault(display_name, []).append(relative)

        for item in files:
            filename = Path(str(item.get("path", ""))).name
            for _, (display_name, marker_files) in FRAMEWORK_MARKERS.items():
                if filename in marker_files:
                    frameworks.setdefault(display_name, []).append(
                        str(item["path"])
                    )

        for framework, paths in frameworks.items():
            for path in sorted(set(paths)):
                evidence.append({
                    "type": "framework_manifest_or_marker",
                    "path": path,
                    "value": framework,
                })

        ranked_languages = sorted(
            language_counts.items(),
            key=lambda pair: (-pair[1], pair[0]),
        )

        return {
            "schema_version": "1.0",
            "languages": [
                {"name": name, "file_count": count}
                for name, count in ranked_languages
            ],
            "primary_language": ranked_languages[0][0] if ranked_languages else None,
            "frameworks": [
                {"name": name, "evidence": sorted(set(paths))}
                for name, paths in sorted(frameworks.items())
            ],
            "manifests": sorted(set(manifest_paths)),
            "evidence": evidence,
            "warnings": (
                ["No supported programming-language files were detected."]
                if not ranked_languages else []
            ),
        }

    @staticmethod
    def _is_manifest(name: str) -> bool:
        if name in MANIFESTS:
            return True
        return name.endswith(".csproj")
