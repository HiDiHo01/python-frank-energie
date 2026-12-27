"""Offline regression checks for the Smart Feed-In contract diagnostic (#339)."""

import io
import json
from datetime import date
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import diagnose_frank_battery_summary as shared
from scripts import diagnose_frank_feed_in_sessions as diagnostic

START = date(2026, 12, 1)
END = date(2026, 12, 2)
PRIVATE = "synthetic-private-device"
SITE = "1234AB 10"
ENV = Path(".env")
CREDENTIALS = {"FRANK_EMAIL": "example@example.test", "FRANK_PASSWORD": "synthetic"}
LOGIN = {"login": {"authToken": "synthetic-token"}}
INVENTORY = {
    "smartPvSystems": [
        {"id": "other", "provider": "synthetic", "deletedAt": None},
        {"id": PRIVATE, "provider": "synthetic-private-provider", "deletedAt": None},
    ]
}
PERIOD = {
    "smartFeedInSessions": {
        "deviceId": PRIVATE,
        "periodStartDate": START.isoformat(),
        "periodEndDate": END.isoformat(),
        "periodGeneratedVolume": 12.3,
        "periodGeneratedVolumeEstimate": 13.1,
        "periodInjectedVolume": 6.2,
        "periodBonus": 1.2,
        "periodSavings": -0.5,
        "sessions": [{"date": END.isoformat(), "bonus": 0, "result": -1, "status": "UNKNOWN"}],
    }
}
DAY = {
    "smartFeedInSession": {
        "deviceId": PRIVATE,
        "date": END.isoformat(),
        "generatedVolume": 0,
        "generatedVolumeEstimate": None,
        "injectedVolume": "invalid",
        "bonus": -1.2,
        "intervals": [
            {"generatedVolume": 0, "generatedVolumeEstimate": 1.0, "price": -0.2, "injectedVolume": 7.2},
            {"generatedVolume": float("inf"), "generatedVolumeEstimate": None},
        ],
    }
}


def test_separated_fields_and_no_legacy_volume() -> None:
    """Never infer or merge PV production, estimated production, injection and bonus."""
    report = diagnostic.summarize(PERIOD, PRIVATE, START, END)
    selected = report["fields"]
    for field in ("periodGeneratedVolume", "periodGeneratedVolumeEstimate", "periodInjectedVolume", "periodBonus"):
        assert selected[field] == "positive_number"
    assert selected["periodSavings"] == "negative_number"
    assert "periodVolume" not in selected
    assert "volume" not in report["sessions"]["field_shapes"]
    assert report["sessions"]["field_shapes"]["bonus"] == {"zero": 1}
    rendered = json.dumps(report)
    for value in (PRIVATE, "12.3", "13.1", "6.2", "1.2"):
        assert value not in rendered


def test_daily_shapes_and_no_interval_injection() -> None:
    """Keep actual zero, null, malformed and non-finite fields distinct."""
    report = diagnostic.summarize(DAY, PRIVATE, END, END, daily=True)
    assert report["fields"]["generatedVolume"] == "zero"
    assert report["fields"]["generatedVolumeEstimate"] == "null"
    assert report["fields"]["injectedVolume"] == "string"
    assert report["fields"]["savings"] == "missing"
    assert report["fields"]["bonus"] == "negative_number"
    intervals = report["intervals"]["field_shapes"]
    assert intervals["generatedVolume"] == {"zero": 1, "nonfinite": 1}
    assert intervals["generatedVolumeEstimate"] == {"positive_number": 1, "null": 1}
    assert "injectedVolume" not in intervals
    assert "7.2" not in json.dumps(report)


@pytest.mark.parametrize(
    ("payload", "state"),
    [({}, "missing"), ({"smartFeedInSession": None}, "null"), ({"smartFeedInSession": []}, "empty_list")],
)
def test_invalid_or_empty_root(payload: dict[str, object], state: str) -> None:
    """A missing or invalid root does not imply zero generation."""
    assert diagnostic.summarize(payload, PRIVATE, END, END, daily=True)["root_state"] == state


@pytest.mark.parametrize(
    "systems",
    [
        [],
        None,
        [{"id": PRIVATE}],
        [{"id": PRIVATE, "deletedAt": "2026-12-01"}],
        [{"id": PRIVATE, "deletedAt": None}, {"id": PRIVATE, "deletedAt": None}],
        [{"id": " ", "deletedAt": None}],
        [None],
    ],
)
def test_invalid_inventory_rejected(systems: object) -> None:
    """A missing/deleted/ambiguous PV is not an authorized device selection."""
    with pytest.raises(diagnostic.DiagnosticError) as error:
        diagnostic.choose_pv({"smartPvSystems": systems}, 1)
    assert PRIVATE not in str(error.value)


async def test_exact_site_and_device_bound_read_plan() -> None:
    """Scope inventory by site and both session reads to one selected device."""
    with (
        patch.object(diagnostic, "load_env_values", return_value=CREDENTIALS),
        patch.object(diagnostic, "request", side_effect=[LOGIN, INVENTORY, PERIOD, DAY]) as fetch,
    ):
        result = await diagnostic.run_live(ENV, SITE, 2, START, END, END)
    assert result["status"] == "observed"
    assert result["provider_shape"] == "string"
    assert fetch.call_count == 4
    inventory, period, day = fetch.call_args_list[1:]
    assert inventory.args[0] == "SmartPvSystems"
    assert "smartPvSystems(siteReference: $siteReference)" in inventory.args[1]
    assert inventory.args[2] == {"siteReference": SITE}
    assert period.args[0] == "SmartFeedInSessions"
    assert period.args[2] == {"deviceId": PRIVATE, "startDate": START.isoformat(), "endDate": END.isoformat()}
    assert day.args[0] == "SmartFeedInSession"
    assert day.args[2] == {"deviceId": PRIVATE, "date": END.isoformat()}
    assert "periodGeneratedVolumeEstimate" in period.args[1]
    assert "sessions { bonus cumulativeBonus cumulativeResult date result status }" in period.args[1]
    assert "intervals { intervalStart intervalEnd generatedVolume generatedVolumeEstimate price }" in day.args[1]
    assert PRIVATE not in json.dumps(result)
    assert SITE not in json.dumps(result)
    assert "synthetic-private-provider" not in json.dumps(result)


@pytest.mark.parametrize(
    "invalid",
    [
        {"smartFeedInSessions": {"deviceId": "other"}},
        {"smartFeedInSessions": {"deviceId": PRIVATE, "periodStartDate": "2026-11-30"}},
        {"smartFeedInSessions": None},
    ],
)
async def test_bad_period_stops_before_day(invalid: dict[str, object]) -> None:
    """Do not perform a day request following mismatching period evidence."""
    with (
        patch.object(diagnostic, "load_env_values", return_value=CREDENTIALS),
        patch.object(diagnostic, "request", side_effect=[LOGIN, INVENTORY, invalid]) as fetch,
    ):
        report = await diagnostic.run_live(ENV, SITE, 2, START, END, END)
    assert fetch.call_count == 3
    assert report["status"] == "incomplete"
    assert report["day"]["root_state"] == "not_requested"


async def test_day_failure_preserves_period_without_retry() -> None:
    """Keep independent period evidence when a day fetch fails or is rate limited."""
    with (
        patch.object(diagnostic, "load_env_values", return_value=CREDENTIALS),
        patch.object(
            diagnostic, "request", side_effect=[LOGIN, INVENTORY, PERIOD, diagnostic.DiagnosticError(PRIVATE)]
        ) as fetch,
    ):
        report = await diagnostic.run_live(ENV, SITE, 2, START, END, END)
    assert fetch.call_count == 4
    assert report["status"] == "incomplete"
    assert report["day"]["root_state"] == "request_error"
    assert report["period"]["fields"]["periodInjectedVolume"] == "positive_number"
    assert PRIVATE not in json.dumps(report)


async def test_unverified_date_not_claimed_observed() -> None:
    """A timestamp's timezone is evidence, not proof of the requested calendar day."""
    day = {"smartFeedInSession": {"deviceId": PRIVATE, "date": "2026-12-01T23:00:00Z"}}
    with (
        patch.object(diagnostic, "load_env_values", return_value=CREDENTIALS),
        patch.object(diagnostic, "request", side_effect=[LOGIN, INVENTORY, PERIOD, day]),
    ):
        report = await diagnostic.run_live(ENV, SITE, 2, START, END, END)
    assert report["status"] == "incomplete"
    assert report["day"]["day_check"] == "offset_timestamp"


async def test_auth_failure_does_not_read_inventory() -> None:
    """No login token means no inventory or session reads."""
    with (
        patch.object(diagnostic, "load_env_values", return_value=CREDENTIALS),
        patch.object(diagnostic, "request", return_value={"login": None}) as fetch,
        pytest.raises(diagnostic.DiagnosticError, match="Login returned no usable token"),
    ):
        await diagnostic.run_live(ENV, SITE, 2, START, END, END)
    assert fetch.call_count == 1


async def test_invalid_site_no_credentials_or_requests() -> None:
    """Never fall back to an unscoped inventory."""
    with (
        patch.object(diagnostic, "load_env_values", return_value=CREDENTIALS),
        patch.object(diagnostic, "credentials_from_values") as credentials,
        patch.object(diagnostic, "request") as fetch,
        pytest.raises(diagnostic.DiagnosticError, match="site reference"),
    ):
        await diagnostic.run_live(ENV, "", 1, START, END, END)
    credentials.assert_not_called()
    fetch.assert_not_called()


def test_offline_cli_no_network_or_credentials(capsys) -> None:
    """Offline mode needs only two ordered envelopes on bounded standard input."""
    content = json.dumps([{"data": PERIOD}, {"data": DAY}]).encode()
    args = ["diagnose", "--offline", "--start", START.isoformat(), "--end", END.isoformat(), "--day", END.isoformat()]
    with (
        patch("sys.argv", args),
        patch("sys.stdin", io.TextIOWrapper(io.BytesIO(content))),
        patch.object(diagnostic, "request") as fetch,
        patch.object(diagnostic, "load_env_values") as credentials,
    ):
        assert diagnostic.main() == 0
    fetch.assert_not_called()
    credentials.assert_not_called()
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "offline_only"
    assert report["period"]["device_identity"] == "unverified"


def test_period_heterogeneous_shapes_are_not_cross_mapped() -> None:
    """Different shapes catch accidental swaps between the three PV totals."""
    data = {
        "smartFeedInSessions": {
            "periodGeneratedVolume": 0,
            "periodGeneratedVolumeEstimate": None,
            "periodInjectedVolume": 9.5,
        }
    }
    values = diagnostic.summarize(data, None, START, END)["fields"]
    assert values["periodGeneratedVolume"] == "zero"
    assert values["periodGeneratedVolumeEstimate"] == "null"
    assert values["periodInjectedVolume"] == "positive_number"


async def test_env_site_reference_preserves_provider_spaces(tmp_path) -> None:
    """Site references containing spaces are valid and remain opaque."""
    env = tmp_path / ".env"
    env.write_text(
        'FRANK_EMAIL=example@example.test\nFRANK_PASSWORD=synthetic\nFRANK_ENERGIE_SITE_REFERENCE="1234AB 10"\n',
        encoding="utf-8",
    )
    with patch.object(diagnostic, "request", side_effect=[LOGIN, INVENTORY, PERIOD, DAY]) as fetch:
        report = await diagnostic.run_live(env, None, 2, START, END, END)
    assert fetch.call_count == 4
    assert fetch.call_args_list[1].args[2] == {"siteReference": SITE}
    assert report["status"] == "observed"
    assert SITE not in json.dumps(report)


async def test_missing_env_reference_fails_before_login(tmp_path) -> None:
    """Do not guess an account-wide scope when the configured site is missing."""
    env = tmp_path / ".env"
    env.write_text("FRANK_EMAIL=example@example.test\nFRANK_PASSWORD=synthetic\n", encoding="utf-8")
    with (
        patch.object(diagnostic, "request") as fetch,
        patch.object(diagnostic, "credentials_from_values") as credentials,
        pytest.raises(diagnostic.DiagnosticError, match="FRANK_ENERGIE_SITE_REFERENCE"),
    ):
        await diagnostic.run_live(env, None, 2, START, END, END)
    fetch.assert_not_called()
    credentials.assert_not_called()


@pytest.mark.parametrize("override", [None, "other valid site"])
async def test_live_config_is_read_once_from_one_snapshot(override: str | None) -> None:
    """Keep the selected configuration consistent; an explicit site still wins."""
    first = {**CREDENTIALS, "FRANK_ENERGIE_SITE_REFERENCE": SITE}
    second = {"FRANK_EMAIL": "other@example.test", "FRANK_PASSWORD": "other", "FRANK_ENERGIE_SITE_REFERENCE": "other"}
    with (
        patch.object(diagnostic, "load_env_values", side_effect=[first, second]) as read,
        patch.object(diagnostic, "request", side_effect=[LOGIN, INVENTORY, PERIOD, DAY]) as fetch,
    ):
        report = await diagnostic.run_live(ENV, override, 2, START, END, END)
    read.assert_called_once_with(ENV)
    assert fetch.call_args_list[0].args[2] == {
        "email": CREDENTIALS["FRANK_EMAIL"],
        "password": CREDENTIALS["FRANK_PASSWORD"],
    }
    assert fetch.call_args_list[1].args[2] == {"siteReference": SITE if override is None else override}
    assert report["status"] == "observed"


async def test_missing_credentials_fail_before_login() -> None:
    """A valid site without valid credentials must not issue any requests."""
    with (
        patch.object(diagnostic, "load_env_values", return_value={"FRANK_ENERGIE_SITE_REFERENCE": SITE}),
        patch.object(diagnostic, "request") as fetch,
        pytest.raises(diagnostic.DiagnosticError, match="FRANK_EMAIL"),
    ):
        await diagnostic.run_live(ENV, None, 2, START, END, END)
    fetch.assert_not_called()


def test_day_decode_recursion_preserves_cli_period(capsys) -> None:
    """Normalize a shared real-transport decoder failure without losing prior evidence."""
    marker = b"synthetic-private-day-response"
    bodies = [json.dumps({"data": value}).encode() for value in (LOGIN, INVENTORY, PERIOD)] + [marker]
    decode = json.loads

    def decode_response(content):
        if content == marker:
            raise RecursionError("synthetic-private-decoding-failure")
        return decode(content)

    args = [
        "diagnose",
        "--live",
        "--pv-number",
        "2",
        "--site-reference",
        SITE,
        "--start",
        START.isoformat(),
        "--end",
        END.isoformat(),
        "--day",
        END.isoformat(),
    ]
    with (
        patch("sys.argv", args),
        patch.object(diagnostic, "load_env_values", return_value=CREDENTIALS),
        patch.object(shared.http.client, "HTTPSConnection") as connect,
        patch.object(shared.json, "loads", side_effect=decode_response),
    ):
        response = connect.return_value.getresponse.return_value
        response.status = 200
        response.read.side_effect = bodies
        assert diagnostic.main() == 1
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["status"] == "incomplete"
    assert report["day"] == {"root_state": "request_error"}
    assert report["period"]["fields"]["periodInjectedVolume"] == "positive_number"
    assert connect.call_count == 4
    assert connect.return_value.close.call_count == 4
    assert captured.err == ""
    assert "synthetic-private" not in captured.out


@pytest.mark.parametrize("content", [b'{"data":', b"\xff"])
def test_shared_decoder_sanitizes_invalid_json_and_utf8(content: bytes) -> None:
    """The common ValueError handler covers malformed JSON and Unicode decoding."""
    with (
        patch.object(shared.http.client, "HTTPSConnection") as connect,
        pytest.raises(shared.DiagnosticError, match=r"^SmartFeedInSession: invalid JSON\.$") as error,
    ):
        response = connect.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = content
        shared.request("SmartFeedInSession", diagnostic.DAY, {})
    assert error.value.__suppress_context__
    connect.return_value.close.assert_called_once()
