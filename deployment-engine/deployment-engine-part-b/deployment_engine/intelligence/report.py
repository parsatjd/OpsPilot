
from __future__ import annotations

from pathlib import Path
from typing import Any
import json
import os
import tempfile


class ReportWriter:
    """Persist intelligence reports as UTF-8 JSON files."""

    def write(
        self,
        report: dict[str, Any],
        destination: Path,
    ) -> Path:
        destination = destination.expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)

        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
        )

        try:
            with os.fdopen(file_descriptor, "w", encoding="utf-8") as file:
                json.dump(
                    report,
                    file,
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                file.write("\n")
                file.flush()
                os.fsync(file.fileno())

            os.replace(temporary_name, destination)

        except Exception:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
            raise

        return destination
