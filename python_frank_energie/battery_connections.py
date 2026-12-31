"""Opt-in Smart Battery linking documents and privacy-safe response models."""

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .exceptions import RequestException
from .extra_queries import optional_record, optional_records

START_BATTERY_CONNECTION_QUERY = """
    query SmartBatteryStartConnectingBattery($provider: String!) {
        smartBatteryStartConnectingBattery(provider: $provider) {
            loginUrl
            redirectUrl
        }
    }
"""
BATTERY_CONNECT_REQUESTS_QUERY = """
    query SmartBatteryGetConnectRequests {
        smartBatteryConnectRequests {
            brand
            error
            id
            status
        }
    }
"""
BATTERY_CONNECT_REQUEST_DEVICES_QUERY = """
    query SmartBatteryGetConnectRequestDevices($sessionId: String!) {
        smartBatteryConnectRequestDevices(sessionId: $sessionId) {
            deviceId
            subtitle
            title
        }
    }
"""


def require_connection_argument(value: str, name: str) -> None:
    """Require a nonblank string without coercing an opaque provider identifier."""
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{name} must be a nonblank string without surrounding whitespace")


def _text(record: dict[str, object], key: str) -> str | None:
    """Preserve nullable provider text without guessing a closed set of statuses."""
    value = record[key]
    if value is not None and not isinstance(value, str):
        raise RequestException(f"Invalid Smart Battery connection field {key}: expected text or null")
    return value


def _identifier(record: dict[str, object], key: str) -> str:
    """Require an opaque nonblank identifier; do not emit its value in errors."""
    value = _text(record, key)
    if value is None or not value.strip() or value != value.strip():
        raise RequestException(f"Missing or invalid Smart Battery connection field {key}")
    return value


def _https_url(record: dict[str, object], key: str) -> str:
    """Apply the SDK's conservative HTTPS-only policy; never follow the URL."""
    value = _identifier(record, key)
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value) or "\\" in value:
        raise RequestException(f"Invalid Smart Battery connection URL {key}")
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise RequestException(f"Invalid Smart Battery connection URL {key}")
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme == "https"
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and (parsed.port is None or parsed.port > 0)
        )
    except ValueError:
        raise RequestException(f"Invalid Smart Battery connection URL {key}") from None
    if not valid:
        raise RequestException(f"Invalid Smart Battery connection URL {key}")
    return value


@dataclass(frozen=True, slots=True)
class SmartBatteryConnectionUrls:
    """Sensitive URLs returned by an explicit connection initiation."""

    login_url: str = field(repr=False)
    redirect_url: str = field(repr=False)

    @classmethod
    def from_response(cls, response: object) -> "SmartBatteryConnectionUrls | None":
        """Parse the selected URLs, preserving an explicit null outcome."""
        record = optional_record(response, "smartBatteryStartConnectingBattery", frozenset({"loginUrl", "redirectUrl"}))
        if record is None:
            return None
        return cls(_https_url(record, "loginUrl"), _https_url(record, "redirectUrl"))


@dataclass(frozen=True, slots=True)
class SmartBatteryConnectRequest:
    """Provider-reported outstanding connection request, not a linked battery."""

    id: str = field(repr=False)
    brand: str | None = field(repr=False)
    error: str | None = field(repr=False)
    status: str | None = field(repr=False)

    @classmethod
    def from_response(cls, response: object) -> "list[SmartBatteryConnectRequest] | None":
        """Validate complete selected records while preserving null and empty lists."""
        records = optional_records(
            response, "smartBatteryConnectRequests", frozenset({"brand", "error", "id", "status"})
        )
        if records is None:
            return None
        return [
            cls(_identifier(row, "id"), _text(row, "brand"), _text(row, "error"), _text(row, "status"))
            for row in records
        ]


@dataclass(frozen=True, slots=True)
class SmartBatteryConnectRequestDevice:
    """Candidate device returned for a requested connection session."""

    device_id: str = field(repr=False)
    title: str | None = field(repr=False)
    subtitle: str | None = field(repr=False)

    @classmethod
    def from_response(cls, response: object) -> "list[SmartBatteryConnectRequestDevice] | None":
        """Parse candidate devices without treating them as authenticated inventory."""
        records = optional_records(
            response, "smartBatteryConnectRequestDevices", frozenset({"deviceId", "title", "subtitle"})
        )
        if records is None:
            return None
        return [cls(_identifier(row, "deviceId"), _text(row, "title"), _text(row, "subtitle")) for row in records]
