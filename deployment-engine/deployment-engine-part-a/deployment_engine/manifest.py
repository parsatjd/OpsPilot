from __future__ import annotations

from pathlib import Path
import json
import re

from .errors import ManifestError
from .fs_utils import atomic_write_json
from .models import ProjectManifest, utc_now


class ManifestManager:
    SCHEMA_VERSION = "1.0"

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace.expanduser().resolve()

    @staticmethod
    def _validate_project_id(project_id: str) -> None:
        if not re.fullmatch(r"prj_[0-9a-f]{16}", project_id):
            raise ManifestError("Invalid project ID")

    def write(self, manifest: ProjectManifest) -> Path:
        self._validate_project_id(manifest.project_id)
        path = self.workspace / "projects" / manifest.project_id / "manifest.json"
        try:
            atomic_write_json(path, manifest.to_dict())
        except OSError as exc:
            raise ManifestError(f"Could not write project manifest: {exc}") from exc
        return path

    def read(self, project_id: str) -> dict:
        self._validate_project_id(project_id)
        path = self.workspace / "projects" / project_id / "manifest.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ManifestError(f"Could not read manifest for {project_id}") from exc
        if data.get("schema_version") != self.SCHEMA_VERSION:
            raise ManifestError("Unsupported manifest schema version")
        return data
