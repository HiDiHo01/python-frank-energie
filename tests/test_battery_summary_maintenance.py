"""Preserve standalone battery diagnostic behavior through helper extraction."""

import json
import ssl
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from scripts import diagnose_frank_battery_status as status
from scripts import diagnose_frank_battery_summary as summary


@pytest.mark.parametrize("loader", [summary.load_env_values, status._load_dotenv])
def test_dotenv_preserves_ascii_keys_and_quoted_values(tmp_path: Path, loader) -> None:
    """Parse local assignments without expanding non-ASCII variable names."""
    file = tmp_path / "synthetic.env"
    file.write_text("# comment\nexport FRANK_EMAIL='example@example.test' # comment\nVALUE_2=zero\n", encoding="utf-8")
    assert loader(file) == {"FRANK_EMAIL": "example@example.test", "VALUE_2": "zero"}
    file.write_text("KEY_é=example\n", encoding="utf-8")
    with pytest.raises((summary.DiagnosticError, status.DiagnosticError)):
        loader(file)


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("status", None, None),
        ("status", "", ""),
        ("status", "OFFLINE", "OFFLINE"),
        ("status", "synthetic-private-value", "<redacted>"),
        ("lastUpdate", "2026-01-01T00:00:00", "<invalid-timestamp>"),
        ("lastUpdate", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ("totalResult", 0, 0),
        ("totalResult", float("inf"), "<invalid-type-or-number>"),
    ],
)
def test_summary_field_shapes(field: str, value: object, expected: object) -> None:
    """Keep actual zero, explicit null, invalid data and timestamps distinct."""
    assert summary.safe_field(field, value) == expected


@pytest.mark.parametrize("module", [summary, status])
def test_transport_uses_verified_tls_context(module) -> None:
    """Inspect actual SSL context while keeping the request entirely mocked."""
    response = Mock(status=200)
    response.read.return_value = b'{"data": {}}'
    with patch.object(module.http.client, "HTTPSConnection") as factory:
        factory.return_value.getresponse.return_value = response
        request = summary.request if module is summary else status._graphql_request
        assert request("Synthetic", "query Synthetic { synthetic }", {}) == {}
    context = factory.call_args.kwargs["context"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    factory.return_value.close.assert_called_once()


async def test_summary_stops_on_failed_device_without_leaking_identity(tmp_path: Path) -> None:
    """Retain earlier records and stop after the first failed detail request."""
    inventory = {"smartBatteries": [{"id": f"synthetic-device-{i}", "provider": "SESSY"} for i in range(3)]}
    answers = [
        {"login": {"authToken": "synthetic-token"}},
        inventory,
        {"smartBatterySummary": {"status": "CONNECTED"}},
        summary.DiagnosticError("Synthetic: HTTP 429; no retry attempted."),
    ]
    with (
        patch.object(summary, "load_credentials", return_value=("example@example.test", "synthetic")),
        patch.object(summary, "request", side_effect=answers) as request,
        patch.object(summary.asyncio, "sleep"),
    ):
        result = await summary.run(tmp_path / "synthetic.env")
    assert request.call_count == 4
    assert result["battery_count"] == 3
    assert len(result["batteries"]) == 2
    assert result["batteries"][0]["smartBatterySummary"] == {"status": "CONNECTED"}
    assert "429" in result["batteries"][1]["error"]
    assert "synthetic-device-" not in json.dumps(result)
