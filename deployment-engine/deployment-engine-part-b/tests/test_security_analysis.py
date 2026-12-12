from pathlib import Path

from deployment_engine.intelligence.secrets import SecretScanner
from deployment_engine.intelligence.code_analyzer import CodeAnalyzer
from deployment_engine.intelligence.redactor import redact_text


def _scan_entry(path: str, sensitive: bool = False) -> dict:
    item = Path(path)
    return {
        "path": path,
        "name": item.name,
        "suffix": item.suffix.casefold(),
        "sensitive": sensitive,
    }


def test_secret_scanner_detects_inline_password_without_leaking_value(tmp_path: Path):
    secret = "this-is-a-realistic-password-value"
    source = tmp_path / "settings.py"
    source.write_text(f'DATABASE_PASSWORD = "{secret}"\n', encoding="utf-8")
    result = SecretScanner().scan(tmp_path, {"files": [_scan_entry("settings.py")]})
    assert result["finding_count"] == 1
    assert secret not in repr(result)
    assert result["findings"][0]["path"] == "settings.py"


def test_secret_scanner_never_opens_sensitive_filename(tmp_path: Path):
    path = tmp_path / "id_rsa"
    path.write_text("PRIVATE KEY MATERIAL", encoding="utf-8")
    result = SecretScanner().scan(
        tmp_path, {"files": [_scan_entry("id_rsa", sensitive=True)]}
    )
    assert result["files_checked"] == 0


def test_redactor_preserves_assignment_shape_and_removes_value():
    original = 'API_KEY = "ghp_abcdefghijklmnopqrstuvwxyz123456"\n'
    redacted, count = redact_text(original)
    assert count >= 1
    assert "ghp_" not in redacted
    assert "API_KEY" in redacted
    assert "<REDACTED>" in redacted


def test_code_analyzer_extracts_structure_without_executing_code(tmp_path: Path):
    source = tmp_path / "main.py"
    source.write_text(
        "import os\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "TOKEN = os.getenv('SERVICE_TOKEN')\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n"
        "if __name__ == '__main__':\n"
        "    print('run')\n",
        encoding="utf-8",
    )
    result = CodeAnalyzer().analyze(
        tmp_path,
        {"files": [_scan_entry("main.py")]},
        {"findings": []},
    )
    assert result["files_analyzed"] == 1
    assert "fastapi" in result["files"][0]["imports"]
    assert result["files"][0]["route_count"] == 1
    assert "SERVICE_TOKEN" in result["environment_variable_names"]
    assert result["files"][0]["has_main_guard"] is True
    assert "_ai_context" in result


def test_code_analyzer_excludes_secret_bearing_file_from_ai_context(tmp_path: Path):
    secret = "this-is-a-realistic-password-value"
    source = tmp_path / "settings.py"
    source.write_text(f'DATABASE_PASSWORD = "{secret}"\n', encoding="utf-8")
    scan = {"files": [_scan_entry("settings.py")]}
    secrets = SecretScanner().scan(tmp_path, scan)

    result = CodeAnalyzer().analyze(tmp_path, scan, secrets)

    assert result["files_analyzed"] == 1
    assert result["_ai_context"] == []
    assert secret not in repr(result)


def test_secret_scanner_rejects_symlink_outside_snapshot(tmp_path: Path):
    outside = tmp_path.parent / "outside-secret.py"
    outside.write_text('PASSWORD = "should-not-be-read-123"\n', encoding="utf-8")
    link = tmp_path / "linked.py"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        outside.unlink(missing_ok=True)
        return

    result = SecretScanner().scan(tmp_path, {"files": [_scan_entry("linked.py")]})
    assert result["finding_count"] == 0
    assert result["files_checked"] == 0
    outside.unlink(missing_ok=True)
