"""Regression tests for observed Smart Battery status combinations."""

import logging

import pytest

from python_frank_energie.domain import (
    SmartBatteryActivityStatus,
    SmartBatteryConnectionStatus,
    SmartBatteryGridCongestionStatus,
)
from python_frank_energie.models import SmartBatteryStatus, SmartBatterySummary


def test_sessy_summary_preserves_independent_status_fields() -> None:
    """Keep the observed Sessy activity, connection and congestion states independent of steering."""
    summary = SmartBatterySummary.from_dict(
        {
            "lastKnownStateOfCharge": 42,
            "lastKnownStatus": None,
            "lastUpdate": "2025-01-01T00:00:00.000Z",
            "totalResult": 0.0,
            "activityStatus": "CHARGING",
            "status": "CONNECTED",
            "gridCongestionStatus": "ENROLLED",
        }
    )

    assert summary.activity_status is SmartBatteryActivityStatus.CHARGING
    assert summary.connection_status is SmartBatteryConnectionStatus.CONNECTED
    assert summary.grid_congestion_status is SmartBatteryGridCongestionStatus.ENROLLED
    assert summary.last_known_status is SmartBatteryStatus.UNKNOWN


def test_enrolled_grid_congestion_status_is_a_supported_observed_value() -> None:
    """Parse the provider-observed ENROLLED value without using inferred ACTIVE."""
    assert SmartBatteryGridCongestionStatus("ENROLLED") is SmartBatteryGridCongestionStatus.ENROLLED

@pytest.mark.parametrize("raw_status", ["OFFLINE", "offline", "Offline"])
def test_offline_summary_preserves_independent_status_fields(
    caplog: pytest.LogCaptureFixture, raw_status: str
) -> None:
    """Parse observed OFFLINE without warnings or changes to independent statuses."""
    with caplog.at_level(logging.WARNING):
        summary = SmartBatterySummary.from_dict(
            {
                "lastKnownStateOfCharge": 42,
                "lastKnownStatus": "status_idle",
                "lastUpdate": "2025-01-01T00:00:00.000Z",
                "totalResult": 0.0,
                "activityStatus": "STANDBY",
                "status": raw_status,
                "gridCongestionStatus": "ENROLLED",
            }
        )

    assert summary.connection_status is SmartBatteryConnectionStatus.OFFLINE
    assert summary.activity_status is SmartBatteryActivityStatus.STANDBY
    assert summary.grid_congestion_status is SmartBatteryGridCongestionStatus.ENROLLED
    assert summary.last_known_status is SmartBatteryStatus.STATUS_IDLE
    assert not caplog.records
