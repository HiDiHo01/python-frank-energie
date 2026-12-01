"""Shared conversion and dictionary-style access for response models."""

import logging
import math
from datetime import UTC, datetime
from typing import Any, overload
from zoneinfo import ZoneInfo

# Keep existing log filters for messages from the shared model parsers.
_LOGGER = logging.getLogger(f"{__package__}.models")
_UTC_SUFFIX = "+00:00"  # Replaces trailing 'Z' in ISO-8601 UTC timestamps from the API


@overload
def _safe_float(val: Any, precision: int | None = None, *, default: float) -> float: ...
@overload
def _safe_float(val: Any, precision: int | None = None, *, default: None = None) -> float | None: ...
def _safe_float(val: Any, precision: int | None = None, default: float | None = None) -> float | None:
    """Safely convert a value to float, handling NaNs, Infs and optional rounding."""
    if val is None or val == "":
        return default
    try:
        f_val = float(val)
        if math.isnan(f_val) or math.isinf(f_val):
            return default
        return round(f_val, precision) if precision is not None else f_val
    except (TypeError, ValueError):
        return default


def _parse_iso_datetime(value: str | datetime | None, field_name: str = "datetime") -> datetime | None:
    """Parse an ISO-8601 datetime string (or passthrough an existing datetime) to a UTC-aware datetime.

    Python's ``datetime.fromisoformat`` accepts ``+00:00`` but rejects the
    trailing ``Z`` that the Frank Energie API commonly returns (e.g.
    ``2024-01-01T12:00:00Z``).  This helper normalises that suffix before
    parsing so valid timestamps are never silently dropped.

    Date-only strings (e.g. ``"2026-06-01"``) produce naive datetimes;
    these are pinned to UTC via ``replace(tzinfo=UTC)`` so that downstream
    comparisons against timezone-aware ``Price.date_from`` values do not raise
    ``TypeError``.

    Args:
        value: A raw ISO-8601 string, an existing ``datetime`` object, or None.
        field_name: Name used in warning messages to identify the field.

    Returns:
        A UTC-aware ``datetime`` object, or ``None`` when the input is empty or
        cannot be parsed.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", _UTC_SUFFIX))
        except ValueError:
            _LOGGER.warning("Invalid %s format: %s", field_name, value)
            return None
    # Ensure the result is always timezone-aware (UTC)
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _parse_datetime(value: str | None) -> datetime | None:
    """Preserve the legacy UTC attachment and raise on invalid text."""
    if value is None:
        return None
    try:
        dt = datetime.fromisoformat(value.rstrip("Z"))
        return dt.replace(tzinfo=ZoneInfo("UTC"))
    except ValueError as err:
        raise ValueError(f"Invalid datetime string: {value}") from err


class DictLikeMixin:
    """Mixin to allow dataclasses to be accessed like dictionaries for backwards compatibility."""

    def _normalize_key(self, key: str) -> str:
        """Normalize incoming keys to the attribute naming convention (snake_case)."""
        return "".join(["_" + c.lower() if c.isupper() else c for c in key]).lstrip("_")

    def __getitem__(self, key: str) -> Any:
        snake_key = self._normalize_key(key)
        if hasattr(self, snake_key):
            return getattr(self, snake_key)
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: str) -> bool:
        snake_key = self._normalize_key(key)
        return hasattr(self, snake_key) or hasattr(self, key)
