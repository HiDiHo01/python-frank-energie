"""Typed, device-bound Smart Feed-In period and daily session responses."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date as CalendarDate
from datetime import datetime
from enum import StrEnum

from ._model_support import DictLikeMixin
from .exceptions import RequestException


class FeedInSessionStatus(StrEnum):
    """Observed PV session status; unrecognized text is not logged."""

    PROCESSED = "PROCESSED"
    UNKNOWN = "UNKNOWN"


class FeedInPriceType(StrEnum):
    """Observed interval price type; no inferred accounting semantics."""

    ALL_IN = "ALL_IN"
    UNKNOWN = "UNKNOWN"


SMART_FEED_IN_SESSIONS_QUERY = """
    query SmartFeedInSessions($deviceId: String!, $startDate: String!, $endDate: String!) {
        smartFeedInSessions(deviceId: $deviceId, startDate: $startDate, endDate: $endDate) {
            deviceId
            previousSessionDate
            nextSessionDate
            periodStartDate
            periodEndDate
            periodGeneratedVolume
            periodGeneratedVolumeEstimate
            periodInjectedVolume
            periodSavings
            periodBonus
            sessions { bonus cumulativeBonus cumulativeResult date result status }
        }
    }
"""

SMART_FEED_IN_SESSION_QUERY = """
    query SmartFeedInSession($deviceId: String!, $date: String!) {
        smartFeedInSession(deviceId: $deviceId, date: $date) {
            deviceId
            previousSessionDate
            nextSessionDate
            date
            sessionStart
            sessionEnd
            generatedVolume
            generatedVolumeEstimate
            injectedVolume
            savings
            bonus
            status
            intervalPriceType
            intervals { intervalStart intervalEnd generatedVolume generatedVolumeEstimate price }
        }
    }
"""


def validate_device_date(device_id: str, selected_date: CalendarDate) -> None:
    """Reject invalid inputs before any request."""
    if not isinstance(device_id, str) or not device_id.strip():
        raise ValueError("device_id must be a non-empty string")
    if not isinstance(selected_date, CalendarDate) or isinstance(selected_date, datetime):
        raise ValueError("date must be a calendar date, not a datetime")


def validate_period(device_id: str, start_date: CalendarDate, end_date: CalendarDate) -> None:
    """Validate a device-scoped inclusive date range without inferring one."""
    validate_device_date(device_id, start_date)
    validate_device_date(device_id, end_date)
    if start_date > end_date:
        raise ValueError("start_date must not follow end_date")


def _object(value: object, field: str) -> Mapping[str, object]:
    """Reject malformed objects without disclosing raw values."""
    if not isinstance(value, Mapping):
        raise RequestException(f"Invalid Smart Feed-In object: {field}.")
    return value


def _selected(data: Mapping[str, object], key: str) -> object:
    """Distinguish a missing selected field from explicit GraphQL null."""
    if key not in data:
        raise RequestException(f"Missing Smart Feed-In field: {key}.")
    return data[key]


def _number(data: Mapping[str, object], key: str) -> float | None:
    """Parse finite JSON numbers only, keeping null, zero and signs distinct."""
    value = _selected(data, key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RequestException(f"Invalid Smart Feed-In numeric field: {key}.")
    try:
        number = float(value)
    except OverflowError:
        raise RequestException(f"Out-of-range Smart Feed-In numeric field: {key}.") from None
    if not math.isfinite(number):
        raise RequestException(f"Nonfinite Smart Feed-In numeric field: {key}.")
    return number


def _text(data: Mapping[str, object], key: str) -> str | None:
    """Accept an explicit null or a nonblank string, without coercion."""
    value = _selected(data, key)
    if value is not None and (not isinstance(value, str) or not value.strip()):
        raise RequestException(f"Invalid Smart Feed-In string field: {key}.")
    return value


def _date(data: Mapping[str, object], key: str) -> CalendarDate:
    """Read an exact ISO calendar date, not a time or offset."""
    value = _text(data, key)
    if value is not None:
        try:
            parsed = CalendarDate.fromisoformat(value)
        except ValueError:
            raise RequestException(f"Invalid Smart Feed-In date: {key}.") from None
        if parsed.isoformat() == value:
            return parsed
    raise RequestException(f"Invalid Smart Feed-In date: {key}.")


def _optional_date(data: Mapping[str, object], key: str) -> CalendarDate | None:
    """Keep nullable previous and next dates independent of the selected date."""
    return None if _selected(data, key) is None else _date(data, key)


def _timestamp(data: Mapping[str, object], key: str) -> datetime:
    """Read an explicitly timezone-aware timestamp, preserving its offset."""
    value = _text(data, key)
    if value is not None:
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.utcoffset() is not None:
                return parsed
        except (ValueError, OverflowError):
            raise RequestException(f"Invalid Smart Feed-In timestamp: {key}.") from None
    raise RequestException(f"Invalid Smart Feed-In timestamp: {key}.")


def _status(data: Mapping[str, object]) -> FeedInSessionStatus | None:
    """Map only observed status values; preserve null and do not log unknowns."""
    value = _text(data, "status")
    if value is None:
        return None
    return FeedInSessionStatus.PROCESSED if value == "PROCESSED" else FeedInSessionStatus.UNKNOWN


def _price_type(data: Mapping[str, object]) -> FeedInPriceType | None:
    """Map the observed ALL_IN value without assuming it for other prices."""
    value = _text(data, "intervalPriceType")
    if value is None:
        return None
    return FeedInPriceType.ALL_IN if value == "ALL_IN" else FeedInPriceType.UNKNOWN


def _collection(data: Mapping[str, object], key: str) -> list[object]:
    """Distinguish an empty list from missing or malformed collection data."""
    value = _selected(data, key)
    if not isinstance(value, list):
        raise RequestException(f"Invalid Smart Feed-In collection: {key}.")
    return value


def _root(response: object, name: str, device_id: str) -> Mapping[str, object] | None:
    """Verify the complete response envelope and the exact device identity."""
    envelope = _object(response, "response")
    if "errors" in envelope and envelope["errors"] != []:
        raise RequestException("Smart Feed-In GraphQL response contains errors.")
    data = _object(envelope.get("data"), "data")
    value = _selected(data, name)
    if value is None:
        return None
    record = _object(value, name)
    if _text(record, "deviceId") != device_id:
        raise RequestException("Smart Feed-In response device does not match the request.")
    return record


@dataclass(slots=True)
class FeedInDaySummary(DictLikeMixin):
    """A provider period row (monetary values, no generation or injection volume)."""

    date: CalendarDate
    status: FeedInSessionStatus | None
    result: float | None
    cumulative_result: float | None
    bonus: float | None
    cumulative_bonus: float | None

    @classmethod
    def from_dict(cls, value: object) -> FeedInDaySummary:
        """Parse the selected period row without reconstructing amounts."""
        data = _object(value, "sessions[]")
        return cls(
            date=_date(data, "date"),
            status=_status(data),
            result=_number(data, "result"),
            cumulative_result=_number(data, "cumulativeResult"),
            bonus=_number(data, "bonus"),
            cumulative_bonus=_number(data, "cumulativeBonus"),
        )


@dataclass(slots=True)
class FeedInInterval(DictLikeMixin):
    """PV interval generation and a provider price, never interval injection."""

    interval_start: datetime
    interval_end: datetime
    generated_volume: float | None
    generated_volume_estimate: float | None
    price: float | None

    @classmethod
    def from_dict(cls, value: object) -> FeedInInterval:
        """Require aware increasing bounds and preserve nullable numeric values."""
        data = _object(value, "intervals[]")
        start = _timestamp(data, "intervalStart")
        end = _timestamp(data, "intervalEnd")
        if start >= end:
            raise RequestException("Invalid Smart Feed-In interval bounds.")
        return cls(
            interval_start=start,
            interval_end=end,
            generated_volume=_number(data, "generatedVolume"),
            generated_volume_estimate=_number(data, "generatedVolumeEstimate"),
            price=_number(data, "price"),
        )


@dataclass(slots=True)
class SmartFeedInPeriod(DictLikeMixin):
    """Selected inclusive period: independent provider values in kWh and EUR."""

    device_id: str
    period_start_date: CalendarDate
    period_end_date: CalendarDate
    previous_session_date: CalendarDate | None
    next_session_date: CalendarDate | None
    period_generated_volume: float | None
    period_generated_volume_estimate: float | None
    period_injected_volume: float | None
    period_savings: float | None
    period_bonus: float | None
    sessions: list[FeedInDaySummary]

    @classmethod
    def from_dict(
        cls, response: object, *, device_id: str, start_date: CalendarDate, end_date: CalendarDate
    ) -> SmartFeedInPeriod | None:
        """Require matching device/range, reject partial or duplicate rows."""
        validate_period(device_id, start_date, end_date)
        data = _root(response, "smartFeedInSessions", device_id)
        if data is None:
            return None
        if _date(data, "periodStartDate") != start_date or _date(data, "periodEndDate") != end_date:
            raise RequestException("Smart Feed-In response period does not match the request.")
        sessions = [FeedInDaySummary.from_dict(item) for item in _collection(data, "sessions")]
        dates = [session.date for session in sessions]
        if len(set(dates)) != len(dates) or any(not start_date <= day <= end_date for day in dates):
            raise RequestException("Duplicate or out-of-range Smart Feed-In session date.")
        return cls(
            device_id=device_id,
            period_start_date=start_date,
            period_end_date=end_date,
            previous_session_date=_optional_date(data, "previousSessionDate"),
            next_session_date=_optional_date(data, "nextSessionDate"),
            period_generated_volume=_number(data, "periodGeneratedVolume"),
            period_generated_volume_estimate=_number(data, "periodGeneratedVolumeEstimate"),
            period_injected_volume=_number(data, "periodInjectedVolume"),
            period_savings=_number(data, "periodSavings"),
            period_bonus=_number(data, "periodBonus"),
            sessions=sessions,
        )


@dataclass(slots=True)
class SmartFeedInDay(DictLikeMixin):
    """One selected day; generation (kWh), amounts (EUR) and separate intervals (EUR/kWh)."""

    device_id: str
    date: CalendarDate
    previous_session_date: CalendarDate | None
    next_session_date: CalendarDate | None
    session_start: datetime
    session_end: datetime
    generated_volume: float | None
    generated_volume_estimate: float | None
    injected_volume: float | None
    savings: float | None
    bonus: float | None
    status: FeedInSessionStatus | None
    interval_price_type: FeedInPriceType | None
    intervals: list[FeedInInterval]

    @classmethod
    def from_dict(cls, response: object, *, device_id: str, selected_date: CalendarDate) -> SmartFeedInDay | None:
        """Parse one exact day; preserve provider timestamps and independent amounts."""
        validate_device_date(device_id, selected_date)
        data = _root(response, "smartFeedInSession", device_id)
        if data is None:
            return None
        if _date(data, "date") != selected_date:
            raise RequestException("Smart Feed-In response date does not match the request.")
        start = _timestamp(data, "sessionStart")
        end = _timestamp(data, "sessionEnd")
        intervals = [FeedInInterval.from_dict(item) for item in _collection(data, "intervals")]
        _validate_intervals(start, end, intervals)
        return cls(
            device_id=device_id,
            date=selected_date,
            previous_session_date=_optional_date(data, "previousSessionDate"),
            next_session_date=_optional_date(data, "nextSessionDate"),
            session_start=start,
            session_end=end,
            generated_volume=_number(data, "generatedVolume"),
            generated_volume_estimate=_number(data, "generatedVolumeEstimate"),
            injected_volume=_number(data, "injectedVolume"),
            savings=_number(data, "savings"),
            bonus=_number(data, "bonus"),
            status=_status(data),
            interval_price_type=_price_type(data),
            intervals=intervals,
        )


def _validate_intervals(start: datetime, end: datetime, intervals: list[FeedInInterval]) -> None:
    """Reject invalid, overlapping or out-of-session intervals without assuming duration."""
    if start >= end:
        raise RequestException("Invalid Smart Feed-In session bounds.")
    previous_end = start
    for interval in intervals:
        if interval.interval_start < previous_end or interval.interval_end > end:
            raise RequestException("Overlapping, unordered or out-of-session Smart Feed-In intervals.")
        previous_end = interval.interval_end
