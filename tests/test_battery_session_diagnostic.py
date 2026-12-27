"""Offline regression coverage for issue #337's raw contract diagnostic."""

import io
import json
from datetime import date
from unittest.mock import patch

import pytest

from scripts import diagnose_frank_battery_sessions as diagnostic

START = date(2026, 12, 1)
END = date(2026, 12, 2)
DAY = date(2026, 12, 2)
PRIVATE = "private-canary"


def test_period_report_preserves_shapes_without_telemetry() -> None:
    """Differentiate zero, mixed signs, absence and unknown text safely."""
    data = {
        "smartBatterySessions": {
            "deviceId": PRIVATE,
            "periodStartDate": START.isoformat(),
            "periodEndDate": END.isoformat(),
            "periodChargedVolume": 0.0,
            "periodDischargedVolume": None,
            "periodBonus": -25.7,
            "periodSavings": 105.3,
            "periodBreakdownCongestionCompensation": {"amount": 0, "isProvisional": False},
            "sessions": [{"status": PRIVATE, "result": -0.5}, None, {"result": 0}],
            "privateKey": PRIVATE,
        }
    }
    report = diagnostic.summarize(data, "smartBatterySessions", PRIVATE, START, END, DAY)
    assert report["root_state"] == "object"
    assert report["device_identity"] == "matches"
    assert report["start_check"] == "date_matches"
    assert report["end_check"] == "date_matches"
    assert report["fields"]["periodChargedVolume"] == "zero"
    assert report["fields"]["periodDischargedVolume"] == "null"
    assert report["fields"]["periodBonus"] == "negative_number"
    assert report["fields"]["periodSavings"] == "positive_number"
    assert report["fields"]["periodResult"] == "missing"
    assert report["compensation"]["fields"]["isProvisional"] == "boolean_false"
    assert report["sessions"]["malformed_rows"] == 1
    assert report["sessions"]["field_shapes"]["result"] == {"negative_number": 1, "zero": 1}
    rendered = json.dumps(report)
    assert PRIVATE not in rendered
    assert "privateKey" not in rendered
    assert "105.3" not in rendered
    assert "-25.7" not in rendered


@pytest.mark.parametrize(
    ("payload", "state"),
    [
        ({}, "missing"),
        ({"smartBatterySession": None}, "null"),
        ({"smartBatterySession": []}, "empty_list"),
        ({"smartBatterySession": {}}, "empty_object"),
    ],
)
def test_missing_null_empty_and_invalid_roots(payload: dict[str, object], state: str) -> None:
    """Do not treat malformed or missing roots as an empty successful day."""
    report = diagnostic.summarize(payload, "smartBatterySession", PRIVATE, START, END, DAY)
    assert report["root_state"] == state


def test_daily_report_does_not_infer_match_or_duration() -> None:
    """Record mismatch and interval types; never turn timestamp or unit into an assumption."""
    data = {
        "smartBatterySession": {
            "deviceId": "different",
            "date": "2026-12-01",
            "intervalPriceType": PRIVATE,
            "intervals": [
                {"startCharge": 0, "endCharge": 10, "volume": float("inf"), "isCongestion": True},
                {"startCharge": None, "volume": "5", "isCongestion": None},
            ],
        }
    }
    report = diagnostic.summarize(data, "smartBatterySession", PRIVATE, START, END, DAY)
    assert report["device_identity"] == "differs"
    assert report["day_check"] == "date_differs"
    assert report["intervals"]["field_shapes"]["volume"] == {"nonfinite": 1, "string": 1}
    assert report["intervals"]["field_shapes"]["isCongestion"] == {"boolean_true": 1, "null": 1}
    assert PRIVATE not in json.dumps(report)


@pytest.mark.parametrize("error", [[{"message": PRIVATE}], {}, None, "invalid"])
def test_offline_error_envelope_is_not_accepted(error: object) -> None:
    """Reject errored and malformed GraphQL envelopes without leaking details."""
    envelope = {"data": {"smartBatterySessions": {}}, "errors": error}
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.validate_envelope(envelope)
    assert PRIVATE not in str(caught.value)


async def test_live_request_plan_is_bounded_and_device_scoped(tmp_path) -> None:
    """Use one explicit account battery and exactly the two APK-shaped reads."""
    inventory = {"smartBatteries": [{"id": "other"}, {"id": PRIVATE}]}
    period = {"smartBatterySessions": {"deviceId": PRIVATE, "periodStartDate": START.isoformat()}}
    day = {"smartBatterySession": {"deviceId": PRIVATE, "date": DAY.isoformat()}}
    with (
        patch.object(diagnostic, "load_credentials", return_value=("synthetic@example.test", "synthetic")),
        patch.object(
            diagnostic, "request", side_effect=[{"login": {"authToken": PRIVATE}}, inventory, period, day]
        ) as fetch,
    ):
        result = await diagnostic.run_live(tmp_path / ".env", 2, START, END, DAY)
    assert result["status"] == "observed"
    assert fetch.call_count == 4
    period_call, day_call = fetch.call_args_list[-2:]
    assert period_call.args[0] == "SmartBatterySessions"
    assert period_call.args[2] == {"deviceId": PRIVATE, "startDate": START.isoformat(), "endDate": END.isoformat()}
    assert day_call.args[0] == "SmartBatterySession"
    assert day_call.args[2] == {"deviceId": PRIVATE, "date": DAY.isoformat()}
    assert "periodChargedVolume" in period_call.args[1]
    assert "periodBreakdownCongestionCompensation" in period_call.args[1]
    assert "intervals" in day_call.args[1]
    assert "intervalPriceType" in day_call.args[1]
    assert PRIVATE not in json.dumps(result)


async def test_mismatch_and_request_error_do_not_trigger_further_requests(tmp_path) -> None:
    """Stop instead of fetching another day or retrying after invalid evidence."""
    inventory = {"smartBatteries": [{"id": PRIVATE}]}
    prefix = [{"login": {"authToken": PRIVATE}}, inventory]
    with (
        patch.object(diagnostic, "load_credentials", return_value=("synthetic@example.test", "synthetic")),
        patch.object(
            diagnostic, "request", side_effect=[*prefix, {"smartBatterySessions": {"deviceId": "other"}}]
        ) as fetch,
    ):
        report = await diagnostic.run_live(tmp_path / ".env", 1, START, END, DAY)
    assert report["status"] == "incomplete"
    assert report["day"]["root_state"] == "not_requested"
    assert fetch.call_count == 3
    with (
        patch.object(diagnostic, "load_credentials", return_value=("synthetic@example.test", "synthetic")),
        patch.object(diagnostic, "request", side_effect=[*prefix, diagnostic.DiagnosticError("HTTP 429")]) as fetch,
        pytest.raises(diagnostic.DiagnosticError, match="HTTP 429"),
    ):
        await diagnostic.run_live(tmp_path / ".env", 1, START, END, DAY)
    assert fetch.call_count == 3


def test_invalid_selection_and_dates() -> None:
    """Fail closed for duplicate inventory IDs and out-of-range dates."""
    with pytest.raises(diagnostic.DiagnosticError, match="duplicate"):
        diagnostic.choose_battery({"smartBatteries": [{"id": PRIVATE}, {"id": PRIVATE}]}, 1)
    with pytest.raises(diagnostic.DiagnosticError, match="1–31"):
        diagnostic.validate_dates(END, START, DAY)


def test_offline_cli_requires_no_credentials_or_requests(capsys) -> None:
    """The offline mode reports response shapes only and never calls the provider."""
    envelopes = [
        {"data": {"smartBatterySessions": {"deviceId": PRIVATE}}},
        {"data": {"smartBatterySession": {"deviceId": PRIVATE, "intervals": []}}},
    ]
    args = [
        "diagnose",
        "--offline",
        "--start",
        START.isoformat(),
        "--end",
        END.isoformat(),
        "--day",
        DAY.isoformat(),
    ]
    with (
        patch("sys.argv", args),
        patch("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(envelopes).encode()))),
        patch.object(diagnostic, "request") as fetch,
        patch.object(diagnostic, "load_credentials") as credentials,
    ):
        assert diagnostic.main() == 0
    fetch.assert_not_called()
    credentials.assert_not_called()
    output = capsys.readouterr().out
    assert PRIVATE not in output
    report = json.loads(output)
    assert report["status"] == "offline_only"
    assert report["period"]["device_identity"] == "unverified"
    assert report["day"]["intervals"]["state"] == "empty_list"


async def test_auth_failure_does_not_read_inventory(tmp_path) -> None:
    """An unusable login is a failure, not a reason to retry or read devices."""
    with (
        patch.object(diagnostic, "load_credentials", return_value=("synthetic@example.test", "synthetic")),
        patch.object(diagnostic, "request", return_value={"login": None}) as fetch,
        pytest.raises(diagnostic.DiagnosticError, match="Login returned no usable token"),
    ):
        await diagnostic.run_live(tmp_path / ".env", 1, START, END, DAY)
    assert fetch.call_count == 1


async def test_daily_error_retains_independent_period_evidence(tmp_path) -> None:
    """A failed day read must not erase the observed period or trigger retries."""
    responses = [
        {"login": {"authToken": PRIVATE}},
        {"smartBatteries": [{"id": PRIVATE}]},
        {"smartBatterySessions": {"deviceId": PRIVATE, "periodChargedVolume": 0}},
        diagnostic.DiagnosticError(PRIVATE),
    ]
    with (
        patch.object(diagnostic, "load_credentials", return_value=("synthetic@example.test", "synthetic")),
        patch.object(diagnostic, "request", side_effect=responses) as fetch,
    ):
        report = await diagnostic.run_live(tmp_path / ".env", 1, START, END, DAY)
    assert report["status"] == "incomplete"
    assert report["period"]["fields"]["periodChargedVolume"] == "zero"
    assert report["day"]["root_state"] == "request_error"
    assert PRIVATE not in json.dumps(report)
    assert fetch.call_count == 4


@pytest.mark.parametrize(
    ("encoded", "message"),
    [
        (b"{}", "Expected a JSON array"),
        (b"[]", "Expected a JSON array"),
        (b"[{}, {}, {}]", "Expected a JSON array"),
        (b"[{}, {}]", "no data object"),
        (b"not-json", "Cannot read local response JSON"),
        (b"\xff", "Cannot read local response JSON"),
    ],
)
def test_invalid_offline_input(encoded: bytes, message: str) -> None:
    """Reject malformed input or incomplete response pairs."""
    with (
        patch("sys.stdin", io.TextIOWrapper(io.BytesIO(encoded))),
        pytest.raises(diagnostic.DiagnosticError, match=message),
    ):
        diagnostic.read_offline()


def test_offline_input_size_is_bounded() -> None:
    """Read no more than the maximum input size plus one sentinel byte."""
    limit = 2 * diagnostic.MAX_BYTES + 16
    stream = io.BytesIO(b" " * (limit + 10))
    stdin = io.TextIOWrapper(stream)
    with (
        patch("sys.stdin", stdin),
        pytest.raises(diagnostic.DiagnosticError, match="exceeds size limit"),
    ):
        diagnostic.read_offline()
    assert stream.tell() == limit + 1


@pytest.mark.parametrize(
    ("raw", "expected", "state"),
    [
        (None, PRIVATE, "invalid_or_missing"),
        ("", PRIVATE, "invalid_or_missing"),
        (1, PRIVATE, "invalid_or_missing"),
        (PRIVATE, None, "unverified"),
        (PRIVATE, PRIVATE, "matches"),
        ("different", PRIVATE, "differs"),
    ],
)
def test_identity_shape(raw: object, expected: str | None, state: str) -> None:
    """Keep all identity states distinct without returning identifiers."""
    assert diagnostic.device_identity(raw, expected) == state
