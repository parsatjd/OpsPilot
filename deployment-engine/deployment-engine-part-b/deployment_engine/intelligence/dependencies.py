
from __future__ import annotations

from pathlib import Path
from typing import Any
import json
import re


READ_LIMIT = 2 * 1024 * 1024

LOCKFILES = {
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "pipfile.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "go.sum",
    "cargo.lock",
    "gemfile.lock",
}


class DependencyAnalyzer:
    """Read dependency declarations without installing or modifying packages."""

    def analyze(self, root: Path, scan: dict[str, Any]) -> dict[str, Any]:
        root = root.resolve(strict=True)
        declarations: list[dict[str, str]] = []
        lockfiles: list[str] = []
        warnings: list[str] = []
        seen: set[tuple[str, str, str]] = set()

        for item in scan.get("files", []):
            relative = str(item.get("path", ""))
            path = root / relative
            name = path.name.casefold()

            if item.get("sensitive") or not path.is_file():
                continue

            if name in LOCKFILES:
                lockfiles.append(relative)

            if path.stat().st_size > READ_LIMIT:
                if name in {
                    "requirements.txt", "pyproject.toml",
                    "package.json", "composer.json", "go.mod",
                }:
                    warnings.append(f"Dependency file skipped due to size: {relative}")
                continue

            try:
                content = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                warnings.append(f"Could not read dependency file: {relative}")
                continue

            found: list[dict[str, str]] = []


            try:
                if name == "requirements.txt":
                    found = self._requirements(content)

                elif name == "package.json":
                    found = self._package_json(content)

                elif name == "composer.json":
                    found = self._composer_json(content)

                elif name == "go.mod":
                    found = self._go_mod(content)

                elif name == "pyproject.toml":
                    found = self._pyproject(content, warnings, relative)

            except (ValueError, TypeError):
                warnings.append(
                    f"Could not parse dependency file: {relative}"
                )
                continue


            for dependency in found:
                dependency["source"] = relative
                key = (
                    dependency["ecosystem"],
                    dependency["name"].casefold(),
                    dependency["version"],
                )
                if key not in seen:
                    seen.add(key)
                    declarations.append(dependency)

        ecosystems = sorted({item["ecosystem"] for item in declarations})
        lockfile_ecosystems = self._lockfile_ecosystems(lockfiles)

        for ecosystem in ecosystems:
            if ecosystem not in lockfile_ecosystems:
                warnings.append(
                    f"No recognized lockfile found for {ecosystem} dependencies."
                )

        return {
            "schema_version": "1.0",
            "dependencies": declarations,
            "dependency_count": len(declarations),
            "ecosystems": ecosystems,
            "lockfiles": sorted(set(lockfiles)),
            "warnings": sorted(set(warnings)),
            "policy": {
                "installed_packages": False,
                "versions_modified": False,
                "lockfile_contents_fully_resolved": False,
            },
        }

    @staticmethod
    def _requirements(content: str) -> list[dict[str, str]]:
        result = []
        for raw in content.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(("-", "http:")):
                continue
            match = re.match(
                r"^([A-Za-z0-9_.-]+)\s*(==|~=|>=|<=|!=|>|<)?\s*([A-Za-z0-9.*+!_-]+)?",
                line,
            )
            if match:
                name, operator, version = match.groups()
                result.append({
                    "ecosystem": "python",
                    "name": name,
                    "version": f"{operator or ''}{version or 'unspecified'}",
                    "scope": "runtime_or_unspecified",
                })
        return result

    @staticmethod
    def _package_json(content: str) -> list[dict[str, str]]:
        data = json.loads(content)
        result = []
        for section, scope in (
            ("dependencies", "production"),
            ("devDependencies", "development"),
            ("optionalDependencies", "optional"),
            ("peerDependencies", "peer"),
        ):
            values = data.get(section, {})
            if isinstance(values, dict):
                for name, version in values.items():
                    result.append({
                        "ecosystem": "node",
                        "name": str(name),
                        "version": str(version),
                        "scope": scope,
                    })
        return result

    @staticmethod
    def _composer_json(content: str) -> list[dict[str, str]]:
        data = json.loads(content)
        result = []
        for section, scope in (
            ("require", "production"),
            ("require-dev", "development"),
        ):
            values = data.get(section, {})
            if isinstance(values, dict):
                for name, version in values.items():
                    if name == "php" or name.startswith("ext-"):
                        continue
                    result.append({
                        "ecosystem": "php",
                        "name": str(name),
                        "version": str(version),
                        "scope": scope,
                    })
        return result

    @staticmethod
    def _go_mod(content: str) -> list[dict[str, str]]:
        result = []
        in_block = False
        for raw in content.splitlines():
            line = raw.strip()
            if line.startswith("require ("):
                in_block = True
                continue
            if in_block and line == ")":
                in_block = False
                continue
            if line.startswith("require "):
                line = line[len("require "):]
            elif not in_block:
                continue

            parts = line.split()
            if len(parts) >= 2 and not line.startswith("//"):
                result.append({
                    "ecosystem": "go",
                    "name": parts[0],
                    "version": parts[1],
                    "scope": "runtime_or_unspecified",
                })
        return result

    @staticmethod
    def _pyproject(
        content: str,
        warnings: list[str],
        relative: str,
    ) -> list[dict[str, str]]:
        try:
            import tomllib
            data = tomllib.loads(content)
        except (ImportError, ValueError):
            warnings.append(f"Could not parse TOML dependency file: {relative}")
            return []

        result = []
        project = data.get("project", {})
        dependencies = project.get("dependencies", [])
        if isinstance(dependencies, list):
            result.extend(DependencyAnalyzer._requirements("\n".join(dependencies)))

        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group, values in optional.items():
                if isinstance(values, list):
                    for dependency in DependencyAnalyzer._requirements(
                        "\n".join(values)
                    ):
                        dependency["scope"] = f"optional:{group}"
                        result.append(dependency)
        return result

    @staticmethod
    def _lockfile_ecosystems(lockfiles: list[str]) -> set[str]:
        names = {Path(path).name.casefold() for path in lockfiles}
        result = set()
        if names & {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"}:
            result.add("python")
        if names & {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}:
            result.add("node")
        if "composer.lock" in names:
            result.add("php")
        if "go.sum" in names:
            result.add("go")
        if "cargo.lock" in names:
            result.add("rust")
        if "gemfile.lock" in names:
            result.add("ruby")
        return result
