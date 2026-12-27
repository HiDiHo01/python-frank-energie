"""Opt-in Smart Battery session documents and strict, independent read models."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date as CalendarDate
from datetime import datetime
from itertools import pairwise

from .domain import SessionStatus
from .exceptions import RequestException

# Exact app selections observed on one authorized account; do not extend the
# legacy selection or synthesize fields from the two different contracts.
BATTERY_PERIOD_DETAILS_QUERY = """
    query SmartBatterySessions($startDate: String!, $endDate: String!, $deviceId: String!) {
        smartBatterySessions(startDate: $startDate, endDate: $endDate, deviceId: $deviceId) {
            deviceId
            fairUsePolicyVerified
            nextSessionDate
            previousSessionDate
            periodBonus
            periodBreakdownCongestionCompensation { amount isProvisional }
            periodBreakdownDiscountInvoice
            periodBreakdownEpexCorrection
            periodBreakdownFrankSlim
            periodBreakdownTradingResult
            periodChargedVolume
            periodDischargedVolume
            periodEndDate
            periodResult
            periodSavings
            periodStartDate
            sessions { cumulativeResult date result status }
        }
    }
"""

BATTERY_DAY_DETAILS_QUERY = """
    query SmartBatterySession($date: String!, $deviceId: String!) {
        smartBatterySession(date: $date, deviceId: $deviceId) {
            bonus
            breakdownCongestionCompensation { amount isProvisional }
            breakdownDiscountInvoice
            breakdownEpexCorrection
            breakdownFrankSlim
            breakdownTradingResult
            chargedVolume
            date
            deviceId
            dischargedVolume
            fairUsePolicyVerified
            intervalPriceType
            intervals { endCharge intervalEnd intervalStart isCongestion price startCharge volume }
            nextSessionDate
            previousSessionDate
            result
            savings
            sessionEnd
            sessionStart
            status
        }
    }
"""


def validate_battery_session_request(device_id: str, start_date: CalendarDate, end_date: CalendarDate) -> None:
    """Require one opaque device ID and exact calendar dates before any request."""
    if not isinstance(device_id, str) or not device_id.strip():
        raise ValueError("device_id must be a nonblank string")
    if type(start_date) is not CalendarDate or type(end_date) is not CalendarDate:
        raise ValueError("Smart Battery session dates must be calendar dates, not datetimes")
    if start_date > end_date:
        raise ValueError("Smart Battery session start_date must not follow end_date")


def _field(payload: Mapping[str, object], key: str) -> object:
    """Keep missing selected fields distinct from explicit null."""
    if key not in payload:
        raise RequestException(f"Missing Smart Battery session field: {key}")
    return payload[key]


def _object(value: object, key: str) -> Mapping[str, object]:
    """Accept an object, not null or any other response type."""
    if not isinstance(value, Mapping):
        raise RequestException(f"Invalid Smart Battery session object: {key}")
    return value


def _root(data: object, key: str, device_id: str) -> Mapping[str, object]:
    """Reject errored, malformed or misattributed responses without logging data."""
    envelope = _object(data, "response")
    if "errors" in envelope and envelope["errors"] != []:
        raise RequestException("Smart Battery session GraphQL response contains errors")
    payload = _object(_field(envelope, "data"), "data")
    value = _field(payload, key)
    if value is None:
        raise RequestException("Smart Battery session response root is null")
    record = _object(value, key)
    if _field(record, "deviceId") != device_id:
        raise RequestException("Smart Battery session device identity mismatch")
    return record


def _number(payload: Mapping[str, object], key: str) -> float | None:
    """Return finite JSON numbers and explicit null only, never infer zero."""
    value = _field(payload, key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RequestException(f"Invalid Smart Battery session number: {key}")
    try:
        number = float(value)
    except OverflowError:
        raise RequestException(f"Out-of-range Smart Battery session number: {key}") from None
    if not math.isfinite(number):
        raise RequestException(f"Non-finite Smart Battery session number: {key}")
    return number


def _boolean(payload: Mapping[str, object], key: str) -> bool | None:
    """Preserve nullable flags without truthiness coercion."""
    value = _field(payload, key)
    if value is None or isinstance(value, bool):
        return value
    raise RequestException(f"Invalid Smart Battery session flag: {key}")


def _text(payload: Mapping[str, object], key: str) -> str | None:
    """Preserve nullable nonblank strings without logging them."""
    value = _field(payload, key)
    if value is None or (isinstance(value, str) and value.strip()):
        return value
    raise RequestException(f"Invalid Smart Battery session text: {key}")


def _status(payload: Mapping[str, object]) -> SessionStatus | None:
    """Use known statuses; do not send private unknown strings to enum loggers."""
    value = _text(payload, "status")
    if value is None:
        return None
    return next(
        (member for member in SessionStatus if member.value.casefold() == value.casefold()), SessionStatus.UNKNOWN
    )


def _optional_date(payload: Mapping[str, object], key: str) -> CalendarDate | None:
    """Require canonical calendar date strings rather than guessing timezone."""
    value = _text(payload, key)
    if value is None:
        return None
    try:
        parsed = CalendarDate.fromisoformat(value)
    except ValueError:
        raise RequestException(f"Invalid Smart Battery session date: {key}") from None
    if parsed.isoformat() != value:
        raise RequestException(f"Noncanonical Smart Battery session date: {key}")
    return parsed


def _required_date(payload: Mapping[str, object], key: str) -> CalendarDate:
    """Return a required date identity."""
    value = _optional_date(payload, key)
    if value is None:
        raise RequestException(f"Null Smart Battery session date: {key}")
    return value


def _timestamp(payload: Mapping[str, object], key: str) -> datetime | None:
    """Require an explicit timezone offset for an interval or session instant."""
    value = _text(payload, key)
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise RequestException(f"Invalid Smart Battery session timestamp: {key}") from None
    if parsed.utcoffset() is None or "T" not in value:
        raise RequestException(f"Missing offset in Smart Battery session timestamp: {key}")
    return parsed


def _records(payload: Mapping[str, object], key: str) -> list[Mapping[str, object]] | None:
    """Distinguish null rows, an empty list and malformed/partial records."""
    value = _field(payload, key)
    if value is None:
        return None
    if not isinstance(value, list):
        raise RequestException(f"Invalid Smart Battery session list: {key}")
    return [_object(row, key) for row in value]


@dataclass(frozen=True)
class SmartBatteryCongestionCompensation:
    """Provider-reported compensation in EUR with its independent nullable flag."""

    amount: float | None
    is_provisional: bool | None

    @classmethod
    def _parse(cls, payload: Mapping[str, object], key: str) -> SmartBatteryCongestionCompensation | None:
        value = _field(payload, key)
        if value is None:
            return None
        record = _object(value, key)
        return cls(amount=_number(record, "amount"), is_provisional=_boolean(record, "isProvisional"))


@dataclass(frozen=True)
class SmartBatteryPeriodSession:
    """One day's summary row in the enhanced period selection."""

    date: CalendarDate
    cumulative_result: float | None
    result: float | None
    status: SessionStatus | None

    @classmethod
    def _parse(cls, payload: Mapping[str, object]) -> SmartBatteryPeriodSession:
        return cls(
            date=_required_date(payload, "date"),
            cumulative_result=_number(payload, "cumulativeResult"),
            result=_number(payload, "result"),
            status=_status(payload),
        )


def _period_rows(
    payload: Mapping[str, object], start_date: CalendarDate, end_date: CalendarDate
) -> list[SmartBatteryPeriodSession] | None:
    """Validate existing rows independently without generating missing days."""
    records = _records(payload, "sessions")
    if records is None:
        return None
    rows = [SmartBatteryPeriodSession._parse(record) for record in records]
    dates = {row.date for row in rows}
    if len(dates) != len(rows):
        raise RequestException("Duplicate Smart Battery session dates")
    if any(not start_date <= row.date <= end_date for row in rows):
        raise RequestException("Smart Battery session row outside requested period")
    return rows


@dataclass(frozen=True)
class SmartBatteryEnhancedSessions:
    """Explicit enhanced period result; provider amounts and units stay separate.

    Volumes are kWh and monetary amounts EUR for the observed contract. The
    reported result is not recalculated; nested compensation may already be
    included in it. The original SmartBatterySessions model is unchanged.
    """

    device_id: str
    period_start_date: CalendarDate
    period_end_date: CalendarDate
    fair_use_policy_verified: bool | None
    previous_session_date: CalendarDate | None
    next_session_date: CalendarDate | None
    period_charged_volume: float | None
    period_discharged_volume: float | None
    period_savings: float | None
    period_bonus: float | None
    period_result: float | None
    period_breakdown_discount_invoice: float | None
    period_breakdown_epex_correction: float | None
    period_breakdown_frank_slim: float | None
    period_breakdown_trading_result: float | None
    period_breakdown_congestion_compensation: SmartBatteryCongestionCompensation | None
    sessions: list[SmartBatteryPeriodSession] | None

    @classmethod
    def from_dict(
        cls, data: object, *, device_id: str, start_date: CalendarDate, end_date: CalendarDate
    ) -> SmartBatteryEnhancedSessions:
        """Parse the selected period and validate exact device and calendar bounds."""
        validate_battery_session_request(device_id, start_date, end_date)
        payload = _root(data, "smartBatterySessions", device_id)
        if (
            _required_date(payload, "periodStartDate") != start_date
            or _required_date(payload, "periodEndDate") != end_date
        ):
            raise RequestException("Smart Battery session period identity mismatch")
        return cls(
            device_id=device_id,
            period_start_date=start_date,
            period_end_date=end_date,
            fair_use_policy_verified=_boolean(payload, "fairUsePolicyVerified"),
            previous_session_date=_optional_date(payload, "previousSessionDate"),
            next_session_date=_optional_date(payload, "nextSessionDate"),
            period_charged_volume=_number(payload, "periodChargedVolume"),
            period_discharged_volume=_number(payload, "periodDischargedVolume"),
            period_savings=_number(payload, "periodSavings"),
            period_bonus=_number(payload, "periodBonus"),
            period_result=_number(payload, "periodResult"),
            period_breakdown_discount_invoice=_number(payload, "periodBreakdownDiscountInvoice"),
            period_breakdown_epex_correction=_number(payload, "periodBreakdownEpexCorrection"),
            period_breakdown_frank_slim=_number(payload, "periodBreakdownFrankSlim"),
            period_breakdown_trading_result=_number(payload, "periodBreakdownTradingResult"),
            period_breakdown_congestion_compensation=SmartBatteryCongestionCompensation._parse(
                payload, "periodBreakdownCongestionCompensation"
            ),
            sessions=_period_rows(payload, start_date, end_date),
        )


@dataclass(frozen=True)
class SmartBatterySessionInterval:
    """One provider interval; volume in kWh, prices in EUR/kWh for ALL_IN.

    The start/end charge unit is unconfirmed; preserve the numeric value.
    """

    interval_start: datetime
    interval_end: datetime
    start_charge: float | None
    end_charge: float | None
    volume: float | None
    price: float | None
    is_congestion: bool | None

    @classmethod
    def _parse(cls, payload: Mapping[str, object]) -> SmartBatterySessionInterval:
        start = _timestamp(payload, "intervalStart")
        end = _timestamp(payload, "intervalEnd")
        if start is None or end is None or start >= end:
            raise RequestException("Invalid Smart Battery session interval bounds")
        return cls(
            interval_start=start,
            interval_end=end,
            start_charge=_number(payload, "startCharge"),
            end_charge=_number(payload, "endCharge"),
            volume=_number(payload, "volume"),
            price=_number(payload, "price"),
            is_congestion=_boolean(payload, "isCongestion"),
        )


def _intervals(
    payload: Mapping[str, object], session_start: datetime | None, session_end: datetime | None
) -> list[SmartBatterySessionInterval] | None:
    """Verify interval bounds/overlap but do not assume count, DST or completeness."""
    records = _records(payload, "intervals")
    if records is None:
        return None
    intervals = [SmartBatterySessionInterval._parse(record) for record in records]
    if not intervals:
        return intervals
    if session_start is None or session_end is None:
        raise RequestException("Cannot verify Smart Battery intervals without session bounds")
    if any(item.interval_start < session_start or item.interval_end > session_end for item in intervals):
        raise RequestException("Smart Battery interval outside session bounds")
    ordered = sorted(intervals, key=lambda item: item.interval_start)
    if any(left.interval_end > right.interval_start for left, right in pairwise(ordered)):
        raise RequestException("Overlapping Smart Battery session intervals")
    return intervals


@dataclass(frozen=True)
class SmartBatterySessionDetails:
    """One on-demand day detail, independent of the legacy daily summary."""

    device_id: str
    date: CalendarDate
    session_start: datetime | None
    session_end: datetime | None
    previous_session_date: CalendarDate | None
    next_session_date: CalendarDate | None
    fair_use_policy_verified: bool | None
    status: SessionStatus | None
    interval_price_type: str | None
    charged_volume: float | None
    discharged_volume: float | None
    result: float | None
    savings: float | None
    bonus: float | None
    breakdown_discount_invoice: float | None
    breakdown_epex_correction: float | None
    breakdown_frank_slim: float | None
    breakdown_trading_result: float | None
    breakdown_congestion_compensation: SmartBatteryCongestionCompensation | None
    intervals: list[SmartBatterySessionInterval] | None

    @classmethod
    def from_dict(cls, data: object, *, device_id: str, session_date: CalendarDate) -> SmartBatterySessionDetails:
        """Parse one selected day with matching identity and independent values."""
        validate_battery_session_request(device_id, session_date, session_date)
        payload = _root(data, "smartBatterySession", device_id)
        if _required_date(payload, "date") != session_date:
            raise RequestException("Smart Battery session day identity mismatch")
        session_start = _timestamp(payload, "sessionStart")
        session_end = _timestamp(payload, "sessionEnd")
        if session_start is not None and session_end is not None and session_start >= session_end:
            raise RequestException("Invalid Smart Battery session bounds")
        return cls(
            device_id=device_id,
            date=session_date,
            session_start=session_start,
            session_end=session_end,
            previous_session_date=_optional_date(payload, "previousSessionDate"),
            next_session_date=_optional_date(payload, "nextSessionDate"),
            fair_use_policy_verified=_boolean(payload, "fairUsePolicyVerified"),
            status=_status(payload),
            interval_price_type=_text(payload, "intervalPriceType"),
            charged_volume=_number(payload, "chargedVolume"),
            discharged_volume=_number(payload, "dischargedVolume"),
            result=_number(payload, "result"),
            savings=_number(payload, "savings"),
            bonus=_number(payload, "bonus"),
            breakdown_discount_invoice=_number(payload, "breakdownDiscountInvoice"),
            breakdown_epex_correction=_number(payload, "breakdownEpexCorrection"),
            breakdown_frank_slim=_number(payload, "breakdownFrankSlim"),
            breakdown_trading_result=_number(payload, "breakdownTradingResult"),
            breakdown_congestion_compensation=SmartBatteryCongestionCompensation._parse(
                payload, "breakdownCongestionCompensation"
            ),
            intervals=_intervals(payload, session_start, session_end),
        )
