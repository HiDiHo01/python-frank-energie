"""Collect privacy-filtered battery session contract evidence for SDK issue #337.

Run from the repository root with python -m scripts.diagnose_frank_battery_sessions.
Only --live performs requests; it requires an explicitly selected battery.
No SDK import, introspection, automatic retries or device writes.
"""

import argparse
import asyncio
import json
import math
import sys
from datetime import date, datetime
from pathlib import Path

from scripts.diagnose_frank_battery_summary import (
    INVENTORY,
    LOGIN,
    MAX_BYTES,
    DiagnosticError,
    load_credentials,
    request,
)

PERIOD_FIELDS = (
    "deviceId",
    "fairUsePolicyVerified",
    "nextSessionDate",
    "previousSessionDate",
    "periodBonus",
    "periodBreakdownDiscountInvoice",
    "periodBreakdownEpexCorrection",
    "periodBreakdownFrankSlim",
    "periodBreakdownTradingResult",
    "periodChargedVolume",
    "periodDischargedVolume",
    "periodEndDate",
    "periodResult",
    "periodSavings",
    "periodStartDate",
)
DAY_FIELDS = (
    "bonus",
    "breakdownDiscountInvoice",
    "breakdownEpexCorrection",
    "breakdownFrankSlim",
    "breakdownTradingResult",
    "chargedVolume",
    "date",
    "deviceId",
    "dischargedVolume",
    "fairUsePolicyVerified",
    "intervalPriceType",
    "nextSessionDate",
    "previousSessionDate",
    "result",
    "savings",
    "sessionEnd",
    "sessionStart",
    "status",
)
INTERVAL_FIELDS = ("endCharge", "intervalEnd", "intervalStart", "isCongestion", "price", "startCharge", "volume")
ROW_FIELDS = ("cumulativeResult", "date", "result", "status")
COMPENSATION_FIELDS = ("amount", "isProvisional")
PERIOD = (
    """query SmartBatterySessions($startDate: String!, $endDate: String!, $deviceId: String!) {
  smartBatterySessions(startDate: $startDate, endDate: $endDate, deviceId: $deviceId) {
    """
    + " ".join(PERIOD_FIELDS)
    + """
    periodBreakdownCongestionCompensation { amount isProvisional }
    sessions { cumulativeResult date result status }
  }
}"""
)
DAY = (
    """query SmartBatterySession($date: String!, $deviceId: String!) {
  smartBatterySession(date: $date, deviceId: $deviceId) {
    """
    + " ".join(DAY_FIELDS)
    + """
    breakdownCongestionCompensation { amount isProvisional }
    intervals { endCharge intervalEnd intervalStart isCongestion price startCharge volume }
  }
}"""
)


def number_shape(value: int | float) -> str:
    """Distinguish reported numeric sign from an unusable number."""
    try:
        if not math.isfinite(value):
            return "nonfinite"
    except OverflowError:
        return "nonfinite"
    if value == 0:
        return "zero"
    return "positive_number" if value > 0 else "negative_number"


def shape(value: object) -> str:
    """Describe types and numeric sign without returning a provider value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean_true" if value else "boolean_false"
    if isinstance(value, (int, float)):
        return number_shape(value)
    if isinstance(value, str):
        return "string" if value else "empty_string"
    if isinstance(value, dict):
        return "object" if value else "empty_object"
    if isinstance(value, list):
        return "list" if value else "empty_list"
    return "invalid_type"


def fields(payload: dict[str, object], names: tuple[str, ...]) -> dict[str, str]:
    """Describe selected keys; do not reveal unknown keys or arbitrary provider strings."""
    return {key: shape(payload[key]) if key in payload else "missing" for key in names}


def nested(payload: dict[str, object], key: str, names: tuple[str, ...]) -> dict[str, object]:
    """Summarize a nested object (including null and missing) without raw values."""
    value = payload.get(key)
    result: dict[str, object] = {"state": shape(value) if key in payload else "missing"}
    if isinstance(value, dict):
        result["fields"] = fields(value, names)
    return result


def rows(payload: dict[str, object], key: str, names: tuple[str, ...]) -> dict[str, object]:
    """Count row shapes per selected field without reporting individual records."""
    value = payload.get(key)
    result: dict[str, object] = {"state": shape(value) if key in payload else "missing"}
    if not isinstance(value, list):
        return result
    counts: dict[str, dict[str, int]] = {name: {} for name in names}
    malformed = 0
    for row in value:
        if not isinstance(row, dict):
            malformed += 1
            continue
        for name, kind in fields(row, names).items():
            counts[name][kind] = counts[name].get(kind, 0) + 1
    result.update(count=len(value), malformed_rows=malformed, field_shapes=counts)
    return result


def matches_date(value: object, expected: date) -> str:
    """Compare date tokens, without assuming timestamp or inclusive-end semantics."""
    if not isinstance(value, str):
        return shape(value)
    try:
        actual = date.fromisoformat(value)
    except ValueError:
        try:
            timestamp = datetime.fromisoformat(value)
        except ValueError:
            return "invalid_date_or_timestamp"
        return "offset_timestamp" if timestamp.tzinfo is not None else "naive_timestamp"
    return "date_matches" if actual == expected else "date_differs"


def device_identity(raw_id: object, device_id: str | None) -> str:
    """Compare a reported identity without exposing it."""
    if not isinstance(raw_id, str) or not raw_id:
        return "invalid_or_missing"
    if device_id is None:
        return "unverified"
    return "matches" if raw_id == device_id else "differs"


def summarize(
    data: dict[str, object], root: str, device_id: str | None, start: date, end: date, day: date
) -> dict[str, object]:
    """Record evidence of shape and identity, never actual device identifiers or amounts."""
    payload = data.get(root)
    result: dict[str, object] = {"root_state": shape(payload) if root in data else "missing"}
    if not isinstance(payload, dict):
        return result
    result["device_identity"] = device_identity(payload.get("deviceId"), device_id)
    if root == "smartBatterySessions":
        result.update(
            fields=fields(payload, PERIOD_FIELDS),
            start_check=matches_date(payload.get("periodStartDate"), start),
            end_check=matches_date(payload.get("periodEndDate"), end),
            compensation=nested(payload, "periodBreakdownCongestionCompensation", COMPENSATION_FIELDS),
            sessions=rows(payload, "sessions", ROW_FIELDS),
        )
    else:
        result.update(
            fields=fields(payload, DAY_FIELDS),
            day_check=matches_date(payload.get("date"), day),
            compensation=nested(payload, "breakdownCongestionCompensation", COMPENSATION_FIELDS),
            intervals=rows(payload, "intervals", INTERVAL_FIELDS),
        )
    return result


def validate_dates(start: date, end: date, day: date) -> None:
    """Limit a diagnostic to a chosen day inside a bounded 31-day sample."""
    if not start <= day <= end or (end - start).days > 30:
        raise DiagnosticError("Choose a day within a period of 1–31 calendar days.")


def choose_battery(inventory: dict[str, object], battery_number: int) -> str:
    """Select one account inventory row explicitly, refusing invalid or duplicate IDs."""
    batteries = inventory.get("smartBatteries")
    if not isinstance(batteries, list) or not 1 <= battery_number <= len(batteries) <= 25:
        raise DiagnosticError("Battery selection out of range or invalid inventory.")
    ids = [row.get("id") if isinstance(row, dict) else None for row in batteries]
    if any(not isinstance(item, str) or not item for item in ids):
        raise DiagnosticError("Inventory contains an invalid battery ID.")
    if len(set(ids)) != len(ids):
        raise DiagnosticError("Inventory contains duplicate battery IDs.")
    selected = ids[battery_number - 1]
    if not isinstance(selected, str):
        raise DiagnosticError("Invalid selected battery.")
    return selected


async def run_live(env_file: Path, battery_number: int, start: date, end: date, day: date) -> dict[str, object]:
    """Make at most four requests: login, inventory, one period and one day."""
    validate_dates(start, end, day)
    if not 1 <= battery_number <= 25:
        raise DiagnosticError("Choose a battery number between 1 and 25.")
    email, password = await asyncio.to_thread(load_credentials, env_file)
    login = await asyncio.to_thread(request, "Login", LOGIN, {"email": email, "password": password})
    auth = login.get("login")
    token = auth.get("authToken") if isinstance(auth, dict) else None
    if not isinstance(token, str) or not token or any(char.isspace() for char in token):
        raise DiagnosticError("Login returned no usable token.")
    inventory = await asyncio.to_thread(request, "SmartBatteries", INVENTORY, {}, token)
    device_id = choose_battery(inventory, battery_number)
    period = await asyncio.to_thread(
        request,
        "SmartBatterySessions",
        PERIOD,
        {"deviceId": device_id, "startDate": start.isoformat(), "endDate": end.isoformat()},
        token,
    )
    period_report = summarize(period, "smartBatterySessions", device_id, start, end, day)
    if period_report["root_state"] != "object" or period_report.get("device_identity") != "matches":
        return {"period": period_report, "day": {"root_state": "not_requested"}, "status": "incomplete"}
    try:
        detail = await asyncio.to_thread(
            request,
            "SmartBatterySession",
            DAY,
            {"deviceId": device_id, "date": day.isoformat()},
            token,
        )
    except DiagnosticError:
        # Keep the independent, already sanitized period evidence. No retry.
        return {"period": period_report, "day": {"root_state": "request_error"}, "status": "incomplete"}
    day_report = summarize(detail, "smartBatterySession", device_id, start, end, day)
    valid = (
        day_report["root_state"] == "object"
        and day_report.get("device_identity") == "matches"
        and day_report.get("day_check") != "date_differs"
    )
    return {"period": period_report, "day": day_report, "status": "observed" if valid else "incomplete"}


def read_offline() -> tuple[dict[str, object], dict[str, object]]:
    """Read two ordered response envelopes from bounded standard input."""
    limit = 2 * MAX_BYTES + 16
    try:
        content = sys.stdin.buffer.read(limit + 1)
        if len(content) > limit:
            raise DiagnosticError("Local response exceeds size limit.")
        envelopes = json.loads(content)
    except (OSError, ValueError, RecursionError):
        raise DiagnosticError("Cannot read local response JSON.") from None
    if not isinstance(envelopes, list) or len(envelopes) != 2:
        raise DiagnosticError("Expected a JSON array containing period and day envelopes.")
    return validate_envelope(envelopes[0]), validate_envelope(envelopes[1])


def validate_envelope(envelope: object) -> dict[str, object]:
    """Reject invalid or errored envelopes without echoing content."""
    if not isinstance(envelope, dict) or ("errors" in envelope and envelope["errors"] != []):
        raise DiagnosticError("Invalid or errored local GraphQL envelope.")
    data = envelope.get("data")
    if not isinstance(data, dict):
        raise DiagnosticError("Local response has no data object.")
    return data


def main() -> int:
    """Require an explicit live or offline mode before processing any data."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true")
    mode.add_argument(
        "--offline", action="store_true", help="Read a JSON array of period and day envelopes from stdin."
    )
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--battery-number", type=int)
    parser.add_argument("--start", type=date.fromisoformat, required=True)
    parser.add_argument("--end", type=date.fromisoformat, required=True)
    parser.add_argument("--day", type=date.fromisoformat, required=True)
    options = parser.parse_args()
    try:
        validate_dates(options.start, options.end, options.day)
        if options.live:
            if options.battery_number is None:
                raise DiagnosticError("Live mode requires --battery-number.")
            report = asyncio.run(
                run_live(options.env_file, options.battery_number, options.start, options.end, options.day)
            )
        else:
            period, detail = read_offline()
            report = {
                "period": summarize(period, "smartBatterySessions", None, options.start, options.end, options.day),
                "day": summarize(detail, "smartBatterySession", None, options.start, options.end, options.day),
                "status": "offline_only",
            }
    except DiagnosticError as error:
        print(f"Diagnostic failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, allow_nan=False))
    return int(report["status"] == "incomplete")


if __name__ == "__main__":
    sys.exit(main())
