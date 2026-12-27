"""Collect privacy-filtered Smart Feed-In contract evidence for SDK issue #339.

Run from the repository root with python -m scripts.diagnose_frank_feed_in_sessions.
Only --live performs requests, for one explicitly selected site and PV system.
No SDK import, introspection, automatic retries or device writes.
"""

import argparse
import asyncio
import json
import sys
from datetime import date
from pathlib import Path

from scripts.diagnose_frank_battery_sessions import (
    device_identity,
    fields,
    matches_date,
    read_offline,
    rows,
    shape,
    validate_dates,
)
from scripts.diagnose_frank_battery_summary import (
    LOGIN,
    DiagnosticError,
    credentials_from_values,
    load_env_values,
    request,
)

INVENTORY = """query SmartPvSystems($siteReference: String!) {
  smartPvSystems(siteReference: $siteReference) { id provider deletedAt }
}"""
PERIOD_FIELDS = (
    "deviceId",
    "previousSessionDate",
    "nextSessionDate",
    "periodStartDate",
    "periodEndDate",
    "periodGeneratedVolume",
    "periodGeneratedVolumeEstimate",
    "periodInjectedVolume",
    "periodSavings",
    "periodBonus",
)
DAY_FIELDS = (
    "deviceId",
    "previousSessionDate",
    "nextSessionDate",
    "date",
    "sessionStart",
    "sessionEnd",
    "generatedVolume",
    "generatedVolumeEstimate",
    "injectedVolume",
    "savings",
    "bonus",
    "status",
    "intervalPriceType",
)
ROW_FIELDS = ("bonus", "cumulativeBonus", "cumulativeResult", "date", "result", "status")
INTERVAL_FIELDS = ("intervalStart", "intervalEnd", "generatedVolume", "generatedVolumeEstimate", "price")

PERIOD = (
    """query SmartFeedInSessions($deviceId: String!, $startDate: String!, $endDate: String!) {
  smartFeedInSessions(deviceId: $deviceId, startDate: $startDate, endDate: $endDate) {
    """
    + " ".join(PERIOD_FIELDS)
    + """
    sessions { bonus cumulativeBonus cumulativeResult date result status }
  }
}"""
)
DAY = (
    """query SmartFeedInSession($deviceId: String!, $date: String!) {
  smartFeedInSession(deviceId: $deviceId, date: $date) {
    """
    + " ".join(DAY_FIELDS)
    + """
    intervals { intervalStart intervalEnd generatedVolume generatedVolumeEstimate price }
  }
}"""
)


def summarize(
    data: dict[str, object], device_id: str | None, start: date, end: date, *, daily: bool = False
) -> dict[str, object]:
    """Record field shapes and identity without raw measurements, IDs or timestamps."""
    root = "smartFeedInSession" if daily else "smartFeedInSessions"
    payload = data.get(root)
    result: dict[str, object] = {"root_state": shape(payload) if root in data else "missing"}
    if not isinstance(payload, dict):
        return result
    result["device_identity"] = device_identity(payload.get("deviceId"), device_id)
    if daily:
        result.update(
            fields=fields(payload, DAY_FIELDS),
            day_check=matches_date(payload.get("date"), start),
            intervals=rows(payload, "intervals", INTERVAL_FIELDS),
        )
    else:
        result.update(
            fields=fields(payload, PERIOD_FIELDS),
            start_check=matches_date(payload.get("periodStartDate"), start),
            end_check=matches_date(payload.get("periodEndDate"), end),
            sessions=rows(payload, "sessions", ROW_FIELDS),
        )
    return result


def choose_pv(inventory: dict[str, object], number: int) -> tuple[str, str]:
    """Select one non-deleted PV inventory row without guessing a device or site."""
    systems = inventory.get("smartPvSystems")
    if not isinstance(systems, list) or not 1 <= number <= len(systems) <= 25:
        raise DiagnosticError("PV selection out of range or invalid site inventory.")
    ids = set()
    for system in systems:
        if not isinstance(system, dict):
            raise DiagnosticError("Invalid PV inventory record.")
        identity = system.get("id")
        if not isinstance(identity, str) or not identity.strip() or identity in ids:
            raise DiagnosticError("Invalid or duplicate PV inventory ID.")
        ids.add(identity)
    selected = systems[number - 1]
    if "deletedAt" not in selected or selected["deletedAt"] is not None:
        raise DiagnosticError("Selected PV is deleted or its deletion status is unverified.")
    return selected["id"], fields(selected, ("provider",))["provider"]


def matched(report: dict[str, object]) -> bool:
    """Require the actual selected device and a populated root."""
    return report["root_state"] == "object" and report.get("device_identity") == "matches"


async def run_live(
    env_file: Path, site_reference: str | None, pv_number: int, start: date, end: date, day: date
) -> dict[str, object]:
    """Make at most four requests, all data reads bound to the selected site/device."""
    validate_dates(start, end, day)
    values = await asyncio.to_thread(load_env_values, env_file)
    if site_reference is None:
        site_reference = values.get("FRANK_ENERGIE_SITE_REFERENCE")
    if not isinstance(site_reference, str) or not site_reference.strip():
        raise DiagnosticError("Set FRANK_ENERGIE_SITE_REFERENCE in .env or supply a nonblank site reference.")
    if not 1 <= pv_number <= 25:
        raise DiagnosticError("Choose a PV number between 1 and 25.")
    email, password = credentials_from_values(values)
    login = await asyncio.to_thread(request, "Login", LOGIN, {"email": email, "password": password})
    auth = login.get("login")
    token = auth.get("authToken") if isinstance(auth, dict) else None
    if not isinstance(token, str) or not token or any(char.isspace() for char in token):
        raise DiagnosticError("Login returned no usable token.")
    inventory = await asyncio.to_thread(request, "SmartPvSystems", INVENTORY, {"siteReference": site_reference}, token)
    device_id, provider_shape = choose_pv(inventory, pv_number)
    period = await asyncio.to_thread(
        request,
        "SmartFeedInSessions",
        PERIOD,
        {"deviceId": device_id, "startDate": start.isoformat(), "endDate": end.isoformat()},
        token,
    )
    period_report = summarize(period, device_id, start, end)
    result = {"period": period_report, "provider_shape": provider_shape, "status": "incomplete"}
    if not matched(period_report) or "date_differs" in (
        period_report.get("start_check"),
        period_report.get("end_check"),
    ):
        return {**result, "day": {"root_state": "not_requested"}}
    try:
        detail = await asyncio.to_thread(
            request,
            "SmartFeedInSession",
            DAY,
            {"deviceId": device_id, "date": day.isoformat()},
            token,
        )
    except DiagnosticError:
        return {**result, "day": {"root_state": "request_error"}}
    day_report = summarize(detail, device_id, day, day, daily=True)
    if (
        matched(day_report)
        and day_report.get("day_check") == "date_matches"
        and period_report.get("start_check") == "date_matches"
        and period_report.get("end_check") == "date_matches"
    ):
        result["status"] = "observed"
    return {**result, "day": day_report}


def main() -> int:
    """Run only the explicitly selected diagnostic mode."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--offline", action="store_true", help="Read two response envelopes as JSON on stdin.")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--site-reference", help="Defaults to FRANK_ENERGIE_SITE_REFERENCE in the selected .env.")
    parser.add_argument("--pv-number", type=int)
    parser.add_argument("--start", type=date.fromisoformat, required=True)
    parser.add_argument("--end", type=date.fromisoformat, required=True)
    parser.add_argument("--day", type=date.fromisoformat, required=True)
    options = parser.parse_args()
    try:
        validate_dates(options.start, options.end, options.day)
        if options.live:
            if options.pv_number is None:
                raise DiagnosticError("Live mode requires --pv-number.")
            report = asyncio.run(
                run_live(
                    options.env_file, options.site_reference, options.pv_number, options.start, options.end, options.day
                )
            )
        else:
            period, detail = read_offline()
            report = {
                "period": summarize(period, None, options.start, options.end),
                "day": summarize(detail, None, options.day, options.day, daily=True),
                "status": "offline_only",
            }
    except DiagnosticError as error:
        print(f"Diagnostic failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, allow_nan=False))
    return int(report["status"] == "incomplete")


if __name__ == "__main__":
    sys.exit(main())
