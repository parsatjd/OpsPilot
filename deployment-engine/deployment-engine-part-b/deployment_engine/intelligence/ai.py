
from __future__ import annotations

from typing import Any
import json
import os
import urllib.error
import urllib.request


class AIAnalyzer:
    """Optional metadata-only OpenRouter analysis."""

    API_URL = "https://openrouter.ai/api/v1/chat/completions"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout: int = 20,
    ) -> None:
        self.api_key = api_key or os.getenv("OPENROUTER_API_KEY")
        self.model = model or os.getenv("OPENROUTER_MODEL", "openrouter/free")
        self.timeout = timeout

    def analyze(self, report: dict[str, Any]) -> dict[str, Any]:
        if not self.api_key:
            return {
                "enabled": False,
                "status": "skipped",
                "reason": "OPENROUTER_API_KEY is not configured.",
                "suggestions": [],
            }

        metadata = {
            "technology": report.get("technology", {}),
            "dependencies": {
                "ecosystems": report.get("dependencies", {}).get("ecosystems", []),
                "dependency_count": report.get("dependencies", {}).get(
                    "dependency_count", 0
                ),
            },
            "runtime": report.get("runtime", {}),
            "services": report.get("services", {}).get("services", []),
        }

        prompt = (
            "Review this deployment metadata. Do not invent facts. "
            "Return only JSON with keys: summary, risks, questions. "
            "Each risks and questions value must be an array of short strings. "
            "Do not provide shell commands or request source code. "
            "Clearly state uncertainty.\n\n"
            + json.dumps(metadata, ensure_ascii=False)
        )

        payload = {
            "model": self.model,
            "temperature": 0.1,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a cautious deployment metadata reviewer. "
                        "You cannot authorize or execute operations."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "response_format": {"type": "json_object"},
        }

        request = urllib.request.Request(
            self.API_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                response_data = json.loads(response.read().decode("utf-8"))

            content = response_data["choices"][0]["message"]["content"]
            parsed = json.loads(content)

            if not isinstance(parsed, dict):
                raise ValueError("AI response must be a JSON object")

            return {
                "enabled": True,
                "status": "completed",
                "model": self.model,
                "summary": self._safe_text(parsed.get("summary")),
                "risks": self._safe_list(parsed.get("risks")),
                "questions": self._safe_list(parsed.get("questions")),
            }

        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            KeyError,
            IndexError,
            TypeError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            return {
                "enabled": True,
                "status": "failed",
                "reason": type(exc).__name__,
                "suggestions": [],
            }

    @staticmethod
    def _safe_text(value: Any) -> str:
        return value[:2000] if isinstance(value, str) else ""

    @staticmethod
    def _safe_list(value: Any) -> list[str]:
        if not isinstance(value, list):
            return []
        return [
            item[:500]
            for item in value
            if isinstance(item, str)
        ][:20]
