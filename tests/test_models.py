"""Tests for Frank Energie Models."""

import inspect
import json
import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch

import jwt
import pytest
from freezegun import freeze_time
from syrupy.assertion import SnapshotAssertion

from python_frank_energie.domain import (
    PowerDeliveryState,
    SmartBatteryImbalanceStrategy,
    SmartBatteryMode,
    SmartBatteryTradingAlgorithm,
)
from python_frank_energie.exceptions import AuthException, NoMarketPricesAvailableException, RequestException
from python_frank_energie.models import (
    Authentication,
    ChargeSettings,
    ChargeState,
    Connection,
    EnergyCategory,
    EnodeCharger,
    EnodeChargers,
    Invoices,
    MarketPrices,
    Me,
    MonthSummary,
    SmartBatteryAdjustableSettings,
    SmartBatterySession,
    SmartBatterySettings,
    SmartHvac,
    User,
)

from . import load_fixtures

#
# Tests for Authentication Model.
#


def test_authentication_with_expected_parameters():
    """Test Authentication.from_dict with expected parameters."""
    auth = Authentication.from_dict(json.loads(load_fixtures("authentication.json")))
    assert auth
    assert auth.authToken == "hello"
    assert auth.refreshToken == "world"


def test_authentication_with_missing_parameters():
    """Test Authentication.from_dict with missing parameters."""
    with pytest.raises(AuthException) as excinfo:
        Authentication.from_dict({})

    assert "Missing 'data' in authentication response" in str(excinfo.value)


def test_authentication_with_unexpected_response():
    """Test Authentication.from_dict with unexpected response."""
    with pytest.raises(AuthException):
        Authentication.from_dict({"data": {"login": None}})


def test_authentication_error_message():
    """Test Authentication.from_dict with error message."""
    with pytest.raises(AuthException) as excinfo:
        Authentication.from_dict({"errors": [{"message": "help me"}]})

    assert "help me" in str(excinfo.value)


def _make_jwt(exp: object) -> str:
    if exp is None:
        return jwt.encode({}, "test-secret-that-is-long-enough-for-hs256", algorithm="HS256")
    return jwt.encode({"exp": exp}, "test-secret-that-is-long-enough-for-hs256", algorithm="HS256")


def test_authentication_post_init_backfills_expiry_from_persisted_tokens():
    """Authentication built from persisted tokens (no expiry given) decodes exp itself."""
    future = datetime.now(UTC) + timedelta(hours=1)
    token = _make_jwt(int(future.timestamp()))

    auth = Authentication(authToken=token, refreshToken=token, version=None)

    assert auth.token_expires_at is not None
    assert auth.refresh_token_expires_at is not None
    assert auth.is_expired is False


def test_authentication_post_init_expired_token_reports_expired():
    """A persisted token whose exp has already passed is reported as expired."""
    past = datetime.now(UTC) - timedelta(minutes=10)
    token = _make_jwt(int(past.timestamp()))

    auth = Authentication(authToken=token, refreshToken=token, version=None)

    assert auth.is_expired is True


@pytest.mark.parametrize(
    "exp",
    [None, float("inf"), float("-inf"), float("nan"), 10**20, -(10**20), True],
)
def test_decode_jwt_expiry_returns_none_for_invalid_exp(exp):
    """Missing, non-finite, out-of-range, or boolean exp claims yield None, not a raised exception."""
    token = _make_jwt(exp)

    assert Authentication._decode_jwt_expiry(token) is None


def test_decode_jwt_expiry_returns_none_for_undecodable_token():
    """A token that isn't a JWT at all yields None rather than raising."""
    assert Authentication._decode_jwt_expiry("not-a-jwt") is None


def test_from_dict_raises_on_missing_exp_claim():
    """A decodable JWT with no exp claim fails the login/renew parse, not a silent fallback."""
    token = _make_jwt(None)
    response = {"data": {"login": {"authToken": token, "refreshToken": "world"}}}

    with pytest.raises(AuthException, match="Missing or invalid 'exp'"):
        Authentication.from_dict(response)


def test_from_dict_tolerates_undecodable_token():
    """A non-JWT token (e.g. a test/mock token) is tolerated, not raised on."""
    auth = Authentication.from_dict(json.loads(load_fixtures("authentication.json")))

    assert auth.token_expires_at is None
    assert auth.refresh_token_expires_at is None


#
# Tests for Me Model.
#


def test_me_with_expected_parameters(snapshot: SnapshotAssertion):
    """Test Me.from_dict with expected parameters."""
    me = Me.from_dict(json.loads(load_fixtures("me.json")))
    assert me
    assert me == snapshot


def test_me_with_missing_parameters():
    """Test Me.from_dict with missing parameters."""
    with pytest.raises(RequestException) as excinfo:
        Me.from_dict({})

    assert "Missing 'data' in response" in str(excinfo.value)


def test_me_with_unexpected_response():
    """Test Me.from_dict with unexpected response."""
    with pytest.raises(RequestException):
        Me.from_dict({"data": {"me": None}})


def test_me_error_message():
    """Test Me.from_dict with error message."""
    with pytest.raises(RequestException) as excinfo:
        Me.from_dict({"errors": [{"message": "help me"}]})

    assert "help me" in str(excinfo.value)


#
# Tests for User Model.
#


def test_user_with_expected_parameters():
    """Test User.from_dict parses connections as Connection objects."""
    user = User.from_dict(json.loads(load_fixtures("me.json")))
    assert user
    assert len(user.connections) > 0
    assert all(isinstance(conn, Connection) for conn in user.connections)

    # Attribute access
    conn = user.connections[0]
    assert conn.connectionId == "d1v9jvd1jnj0-vd1j09jb-1vd-vfwdon"

    # Dict-like access (for backwards compatibility with HA custom component)
    assert conn["connectionId"] == "d1v9jvd1jnj0-vd1j09jb-1vd-vfwdon"
    assert conn.get("connectionId") == "d1v9jvd1jnj0-vd1j09jb-1vd-vfwdon"
    assert conn.get("estimatedFeedIn") == 0
    assert conn.get("nonExistentKey", "default") == "default"

    ext = conn.get("externalDetails")
    assert ext is not None
    assert ext.get("gridOperator") == "Stedin"

    addr = ext.get("address")
    assert addr is not None
    assert addr.get("city") == "AMSTERDAM"


def test_user_connections_missing():
    """User.from_dict with no 'connections' key returns an empty list."""
    minimal_payload = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
            }
        }
    }
    user = User.from_dict(minimal_payload)
    assert user.connections == []


def test_user_connections_empty_list():
    """User.from_dict with an empty connections array returns an empty list."""
    payload = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
                "connections": [],
            }
        }
    }
    user = User.from_dict(payload)
    assert user.connections == []


def test_user_connections_non_dict_items_skipped():
    """Non-dict entries in connections are silently skipped, no exception raised."""
    payload = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
                "connections": [
                    None,
                    "not-a-dict",
                    42,
                    {"id": "conn-1", "segment": "ELECTRICITY"},  # only this should survive
                ],
            }
        }
    }
    user = User.from_dict(payload)
    assert len(user.connections) == 1
    assert isinstance(user.connections[0], Connection)
    assert user.connections[0].segment == "ELECTRICITY"


def test_user_datetime_z_suffix_parses():
    """createdAt/updatedAt/lastLogin with trailing Z parse to datetime, not None."""
    payload = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
                "lastLogin": "2024-05-01T12:00:00Z",
                "createdAt": "2023-01-15T08:30:00Z",
                "updatedAt": "2024-06-01T00:00:00Z",
            }
        }
    }
    user = User.from_dict(payload)
    assert user.lastLogin is not None, "lastLogin should parse with Z suffix"
    assert user.createdAt is not None, "createdAt should parse with Z suffix"
    assert user.updatedAt is not None, "updatedAt should parse with Z suffix"
    assert user.lastLogin.tzinfo is not None, "lastLogin should be timezone-aware"


def test_user_parser_does_not_log_private_data(caplog: pytest.LogCaptureFixture) -> None:
    """Keep account, invitation, and delivery address details out of model logs."""
    user_data = {
        "id": "synthetic-private-user-id",
        "email": "synthetic-private-user@example.invalid",
        "InviteLinkUser": {"slug": "synthetic-private-invitation"},
        "deliverySites": [{"address": {"street": "synthetic-private-street"}}],
    }

    with caplog.at_level(logging.DEBUG, logger="python_frank_energie.models"):
        user = User.from_dict({"data": {"me": user_data}})

    assert user is not None
    assert user.id == user_data["id"]
    for private_value in (
        "synthetic-private-user-id",
        "synthetic-private-user@example.invalid",
        "synthetic-private-invitation",
        "synthetic-private-street",
    ):
        assert private_value not in caplog.text


def test_user_smart_hvac_parses():
    """smartHvac field is parsed correctly from user payload."""
    payload = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
                "smartHvac": {
                    "isActivated": True,
                    "isAvailableInCountry": True,
                    "userCreatedAt": "2026-06-20T17:00:00Z",
                    "userId": "test-user-id",
                },
            }
        }
    }
    user = User.from_dict(payload)
    assert user.smartHvac == SmartHvac(
        isActivated=True,
        isAvailableInCountry=True,
        userCreatedAt="2026-06-20T17:00:00Z",
        userId="test-user-id",
    )


def test_user_smart_hvac_parses_missing_and_null():
    """smartHvac parses correctly when missing, null, or partially populated."""
    # 1. Missing smartHvac
    payload_missing = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
            }
        }
    }
    user_missing = User.from_dict(payload_missing)
    assert user_missing.smartHvac is None

    # 2. Null smartHvac
    payload_null = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
                "smartHvac": None,
            }
        }
    }
    user_null = User.from_dict(payload_null)
    assert user_null.smartHvac is None

    # 3. Partially populated smartHvac
    payload_partial = {
        "data": {
            "me": {
                "id": "test-id",
                "email": "test@example.com",
                "smartHvac": {
                    "isActivated": False,
                },
            }
        }
    }
    user_partial = User.from_dict(payload_partial)
    assert user_partial.smartHvac == SmartHvac(
        isActivated=False,
        isAvailableInCountry=None,
        userCreatedAt=None,
        userId=None,
    )


#
# Tests for MonthSummary Model.
#


def test_month_summary_with_expected_parameters(snapshot: SnapshotAssertion):
    """Test MonthSummary.from_dict with expected parameters."""
    month_summary = MonthSummary.from_dict(json.loads(load_fixtures("month_summary.json")))
    assert month_summary
    assert month_summary == snapshot


def test_month_summary_legacy_parser_is_removed() -> None:
    """Expose only from_dict and prevent accidental return of the removed parser."""
    assert callable(MonthSummary.from_dict)
    assert not hasattr(MonthSummary, "old_from_dict")


@pytest.mark.parametrize(
    ("source_id", "expected_period"),
    [
        ("synthetic-site|2026-11", "2026-11"),
        ("synthetic-site|2026-12", "2026-12"),
        ("synthetic-site|2027-01", "2027-01"),
        ("synthetic-site|2026", None),
        ("synthetic-site|2027", None),
        ("summary_123", None),
        ("", None),
        ("synthetic-site", None),
        ("synthetic-site-2026-11", None),
        ("synthetic-site|2026-00", None),
        ("synthetic-site|2026-13", None),
        ("synthetic-site|0000-01", None),
        ("synthetic-site|0000", None),
        ("synthetic-site|202", None),
        ("synthetic-site|20260", None),
        ("synthetic-site|2026x", None),
        ("synthetic-site|2026 ", None),
        ("synthetic-site|2026|2027", None),
        ("synthetic-site|2026-1", None),
        ("synthetic-site|2026-011", None),
        ("synthetic-site|2026-11x", None),
        ("synthetic-site|2026-11 ", None),
        ("synthetic-site|2026-11\n", None),
        ("synthetic-site|2026-11|2027-01", None),
        ("synthetic-site||2026-11", None),
        ("|2026-11", None),
        ("synthetic site|2026-11", None),
        ("synthetic-site|２０２６-１１", None),
        ("synthetic-site\u00a0|2026-11", None),
    ],
)
def test_month_summary_period_is_strictly_validated(source_id: str, expected_period: str | None) -> None:
    """Read only exact valid month suffixes; reject unsupported or ambiguous IDs."""
    payload = json.loads(load_fixtures("month_summary.json"))
    payload["data"]["monthSummary"]["_id"] = source_id
    # Deliberately different from the source ID's period, including year rollover.
    payload["data"]["monthSummary"]["lastMeterReadingDate"] = "2027-01-01"

    summary = MonthSummary.from_dict(payload)

    assert summary is not None
    assert summary._id == source_id
    assert summary.period == expected_period
    assert summary.lastMeterReadingDate == "2027-01-01"


def test_month_summary_period_preserves_dataclass_contract() -> None:
    """Adding a read-only derived property must not change fields or constructors."""
    payload = json.loads(load_fixtures("month_summary.json"))
    payload["data"]["monthSummary"]["_id"] = "synthetic-site|2026-11"
    summary = MonthSummary.from_dict(payload)
    assert summary is not None

    assert "period" not in MonthSummary.__dataclass_fields__
    assert "period" not in inspect.signature(MonthSummary).parameters
    assert summary.period == "2026-11"
    with pytest.raises(AttributeError):
        summary.period = "2027-01"

    summary._id = "synthetic-site|2027"
    assert summary.period is None
    with pytest.raises(AttributeError):
        summary.period = "2026-12"

    summary._id = "synthetic-site|2027-01"
    assert summary.period == "2027-01"


@pytest.mark.parametrize(
    "response",
    (
        {"data": {"monthSummary": None}},
        {"data": {"monthSummary": {}}},
        {"data": {}},
    ),
)
def test_month_summary_period_absent_payload_stays_absent(response: dict[str, object]) -> None:
    """An absent source summary has no period; do not invent a current month."""
    assert MonthSummary.from_dict(response) is None


def test_month_summary_source_id_never_appears_in_parser_logs(caplog: pytest.LogCaptureFixture) -> None:
    """Do not log opaque source identifiers that may include customer references."""
    private_id = "synthetic-private-account-reference|2026-11"
    payload = json.loads(load_fixtures("month_summary.json"))
    payload["data"]["monthSummary"]["_id"] = private_id

    with caplog.at_level(logging.DEBUG, logger="python_frank_energie.models"):
        summary = MonthSummary.from_dict(payload)

    assert summary is not None
    assert summary.period == "2026-11"
    assert private_id not in caplog.text
    assert "synthetic-private-account-reference" not in caplog.text


def test_month_summary_with_missing_parameters():
    """Empty payload (no summary yet) should resolve to ``None`` rather than raise.

    Frank Energie does not publish the previous month's invoice for the first
    few days of a new billing month; the coordinator must tolerate that gap.
    """
    assert MonthSummary.from_dict({"data": {}}) is None


def test_month_summary_with_none_payload():
    """``data.monthSummary: null`` is a normal transient state -> ``None``."""
    assert MonthSummary.from_dict({"data": {"monthSummary": None}}) is None


def test_month_summary_with_empty_payload():
    """``data.monthSummary: {}`` is a normal transient state -> ``None``."""
    assert MonthSummary.from_dict({"data": {"monthSummary": {}}}) is None


@pytest.mark.parametrize(
    ("response", "expected_message"),
    [
        ({"errors": [{"message": "Upstream failure"}], "data": None}, "Upstream failure"),
        ({}, "Missing data payload"),
        ({"data": None}, "Missing data payload"),
        ({"data": {}}, None),
        ({"data": {"monthSummary": None}}, None),
        ({"data": {"monthSummary": ["invalid"]}}, "Unexpected monthSummary payload type"),
    ],
)
def test_month_summary_response_envelope_preserves_behavior(
    response: dict[str, object], expected_message: str | None
) -> None:
    """Preserve response-error precedence, absent payloads, and malformed-response handling."""
    if expected_message is None:
        assert MonthSummary.from_dict(response) is None
        return

    with pytest.raises(RequestException) as exc_info:
        MonthSummary.from_dict(response)

    assert str(exc_info.value) == expected_message


def test_month_summary_none_input_still_returns_none() -> None:
    """An entirely absent response must not become a parsing error."""
    assert MonthSummary.from_dict(None) is None


def test_month_summary_with_all_null_fields():
    """All summary fields null -> ``None`` (defense-in-depth)."""
    payload = {
        "data": {
            "monthSummary": {
                "expectedCosts": None,
                "lastMeterReadingDate": None,
                "actualCostsUntilLastMeterReadingDate": None,
            }
        }
    }
    assert MonthSummary.from_dict(payload) is None


def test_month_summary_error_message():
    """Test MonthSummary.from_dict with error message."""
    with pytest.raises(RequestException) as excinfo:
        MonthSummary.from_dict({"errors": [{"message": "help me"}]})

    assert "help me" in str(excinfo.value)


def test_month_summary_malformed_populated_payload_still_raises():
    """A populated-but-malformed summary must still raise (schema-drift signal)."""
    payload = {
        "data": {
            "monthSummary": {
                "_id": "summary_123",
                "actualCostsUntilLastMeterReadingDate": 12.34,
                "expectedCostsUntilLastMeterReadingDate": 20.0,
                "expectedCosts": "not-a-number",
                "lastMeterReadingDate": "2026-05-31",
                "meterReadingDayCompleteness": 1,
                "gasExcluded": False,
                "__typename": "MonthSummary",
            }
        }
    }
    with pytest.raises(RequestException) as excinfo:
        MonthSummary.from_dict(payload)
    assert "Invalid expectedCosts" in str(excinfo.value)


@pytest.mark.parametrize(
    ("missing_field", "expected_error"),
    [
        ("_id", "Invalid _id"),
        ("expectedCostsUntilLastMeterReadingDate", "Invalid expectedCostsUntilLastMeterReadingDate"),
        ("meterReadingDayCompleteness", "Invalid meterReadingDayCompleteness"),
        ("gasExcluded", "Invalid gasExcluded"),
        ("__typename", "Invalid __typename"),
    ],
)
def test_month_summary_rejects_fields_previously_defaulted_by_old_parser(
    missing_field: str, expected_error: str
) -> None:
    """Require complete populated summaries instead of restoring legacy defaults."""
    response = json.loads(load_fixtures("month_summary.json"))
    del response["data"]["monthSummary"][missing_field]

    with pytest.raises(RequestException, match=expected_error):
        MonthSummary.from_dict(response)


@pytest.mark.parametrize(
    "bad_payload",
    ["not-a-dict", ["list", "instead"], 42],
    ids=["string", "list", "int"],
)
def test_month_summary_non_dict_payload_raises(bad_payload):
    """A truthy non-dict monthSummary value is schema drift -> raise."""
    with pytest.raises(RequestException) as excinfo:
        MonthSummary.from_dict({"data": {"monthSummary": bad_payload}})
    assert "Unexpected monthSummary payload type" in str(excinfo.value)


@pytest.mark.parametrize(
    ("last_reading", "completeness", "processed_days"),
    [
        ("2026-11-12", 1.0, 12),
        ("2026-11-12", 0.5, 11),
        ("2026-11-12", 0.9999999999, 11),
        ("2026-11-12", 0.0, 11),
        ("2026-12-31", 1.0, 31),
        ("2027-01-01", 1.0, 1),
        ("2027-01-01", 0.5, 0),
    ],
)
def test_month_summary_daily_averages_respect_meter_reading_completeness(
    last_reading: str,
    completeness: float,
    processed_days: int,
) -> None:
    """Include the last meter-reading day only when fully processed."""
    payload = {
        "data": {
            "monthSummary": {
                "_id": "synthetic-month-summary",
                "actualCostsUntilLastMeterReadingDate": 48.0,
                "expectedCostsUntilLastMeterReadingDate": 36.0,
                "expectedCosts": 90.0,
                "lastMeterReadingDate": last_reading,
                "meterReadingDayCompleteness": completeness,
                "gasExcluded": False,
                "__typename": "MonthSummaryPayload",
            }
        }
    }

    summary = MonthSummary.from_dict(payload)

    assert summary is not None
    divisor = processed_days if processed_days > 0 else 1
    assert summary.costs_per_day_till_now == pytest.approx(48.0 / divisor)
    assert summary.differenceUntilLastMeterReadingDateAvg == pytest.approx(12.0 / divisor)


def test_month_summary_legacy_daily_average_without_completeness() -> None:
    """Keep two-argument callers compatible with the historic day-minus-one behavior."""
    assert MonthSummary.calculate_costs_per_day_till_now(48.0, "2026-11-12") == pytest.approx(48.0 / 11)


def test_month_summary_daily_average_preserves_public_signature() -> None:
    """Do not add public arguments when passing completeness through internal parsers."""
    parameters = inspect.signature(MonthSummary.calculate_costs_per_day_till_now).parameters

    assert tuple(parameters) == ("costs_till_now", "lastMeterReadingDate")


def test_month_summary_observed_delayed_meter_reading() -> None:
    """Use a sanitized November 13 observation with a complete November 12 reading.

    The returned cost amounts and cutoff were observed in the provider response.
    Inclusion of the completed day follows the maintainer-specified calculation
    rule, not an independently documented upstream provider contract.
    """
    retrieved_at = datetime(2026, 11, 13, tzinfo=UTC)
    response = json.loads(load_fixtures("month_summary_observed_2026_11.json"))

    summary = MonthSummary.from_dict(response)

    assert summary is not None
    reading_date = datetime.strptime(summary.lastMeterReadingDate, "%Y-%m-%d").date()
    assert retrieved_at.date() - reading_date == timedelta(days=1)
    assert summary.meterReadingDayCompleteness == 1
    assert summary.actualCostsUntilLastMeterReadingDate == pytest.approx(50.79)
    assert summary.expectedCostsUntilLastMeterReadingDate == pytest.approx(43.40)
    assert summary.expectedCosts == pytest.approx(108.51)
    assert summary.costs_per_day_till_now == pytest.approx(50.79 / 12)
    assert summary.differenceUntilLastMeterReadingDateAvg == pytest.approx((50.79 - 43.40) / 12)


#
# Tests for MarketPrices Model.
#


def test_market_prices_with_expected_parameters():
    """Test MarketPrices.from_dict with expected parameters."""
    market_prices = MarketPrices.from_dict(json.loads(load_fixtures("market_prices.json")))

    assert market_prices
    assert len(market_prices.electricity.price_data) == 24
    assert len(market_prices.gas.price_data) == 24


def test_market_prices_with_missing_parameters():
    """Test MarketPrices.from_dict with missing parameters."""
    with pytest.raises(RequestException) as excinfo:
        MarketPrices.from_dict({})

    assert "Missing 'data' in NL response" in str(excinfo.value)


def test_market_prices_error_message():
    """Test MarketPrices.from_dict with error message."""
    with pytest.raises(RequestException) as excinfo:
        MarketPrices.from_dict({"errors": [{"message": "help me"}]})

    assert "help me" in str(excinfo.value)


def test_market_prices_no_market_prices_available_nl():
    """Test MarketPrices.from_dict raises NoMarketPricesAvailableException for NL 'No marketprices found' errors."""
    with pytest.raises(NoMarketPricesAvailableException) as excinfo:
        MarketPrices.from_dict(
            {"errors": [{"message": "No marketprices found for segment ELECTRICITY for 2026-07-02"}]}
        )

    assert "No marketprices found" in str(excinfo.value)


def test_market_prices_no_market_prices_available_be():
    """Test MarketPrices.from_be_dict raises NoMarketPricesAvailableException for BE 'No marketprices found' errors."""
    with pytest.raises(NoMarketPricesAvailableException) as excinfo:
        MarketPrices.from_be_dict(
            {"errors": [{"message": "No marketprices found for segment ELECTRICITY for 2026-07-02"}]}
        )

    assert "No marketprices found" in str(excinfo.value)


def test_market_prices_no_market_prices_available_fr():
    """Test MarketPrices.from_country_dict raises NoMarketPricesAvailableException for FR 'No marketprices found' errors."""
    with pytest.raises(NoMarketPricesAvailableException) as excinfo:
        MarketPrices.from_country_dict(
            {"errors": [{"message": "No marketprices found for segment ELECTRICITY for 2026-07-02"}]},
            "FR",
        )

    assert "No marketprices found" in str(excinfo.value)


def test_market_prices_from_country_dict_fr():
    """Test MarketPrices.from_country_dict parses a FR market prices payload."""
    market_prices = MarketPrices.from_country_dict(
        {
            "data": {
                "marketPrices": {
                    "electricityPrices": [
                        {
                            "from": "2026-07-22T00:00:00.000Z",
                            "till": "2026-07-22T01:00:00.000Z",
                            "marketPrice": 0.15,
                            "marketPriceTax": 0.03,
                            "sourcingMarkupPrice": 0.02,
                            "energyTaxPrice": 0.01,
                            "perUnit": "KWH",
                        },
                    ],
                    "gasPrices": [],
                }
            }
        },
        "FR",
    )

    assert market_prices.energy_country == "FR"
    assert len(market_prices.electricity.price_data) == 1


@freeze_time("2022-11-21 14:15:00")
def test_market_prices_pricedata_current_hour():
    """Test functionality of MarketPrices.price_data."""
    market_prices = MarketPrices.from_dict(json.loads(load_fixtures("market_prices.json")))

    assert market_prices.electricity.current_hour.market_price == 1.14
    assert market_prices.electricity.current_hour.market_price_tax == 2.14
    assert market_prices.electricity.current_hour.sourcing_markup_price == 3.14
    assert market_prices.electricity.current_hour.energy_tax_price == 4.14
    assert market_prices.electricity.current_hour.market_price_with_tax == pytest.approx(3.28)
    assert market_prices.electricity.current_hour.total == pytest.approx(10.56)
    assert market_prices.electricity.current_hour.for_now is True
    assert market_prices.electricity.current_hour.for_future is False
    assert market_prices.electricity.current_hour.for_today is True

    assert market_prices.electricity.today_min.total == pytest.approx(10.0)
    assert market_prices.electricity.today_max.total == pytest.approx(13.996)
    assert market_prices.electricity.today_avg == pytest.approx(11.230434782608695)


@freeze_time("2022-11-21 14:15:00")
def test_market_prices_pricedata_next_hour():
    """Test functionality of MarketPrices.price_data."""
    market_prices = MarketPrices.from_dict(json.loads(load_fixtures("market_prices.json")))

    future_prices = market_prices.electricity.upcoming
    assert len(future_prices) == 9
    assert future_prices[0].market_price == 1.15
    assert future_prices[1].market_price == 1.16


#
# Tests for Invoices Model.
#


def test_invoices_with_expected_parameters(snapshot: SnapshotAssertion):
    """Test Invoices.from_dict with expected parameters."""
    invoices = Invoices.from_dict(json.loads(load_fixtures("invoices.json")))

    assert invoices
    assert invoices == snapshot


def test_invoices_with_missing_parameters():
    """Test Invoices.from_dict with missing parameters."""
    with pytest.raises(RequestException) as excinfo:
        Invoices.from_dict({})

    assert "Invalid invoices payload" in str(excinfo.value)


def test_invoices_error_message():
    """Test Invoices.from_dict with error message."""
    with pytest.raises(RequestException) as excinfo:
        Invoices.from_dict({"errors": [{"message": "help me"}]})

    assert "help me" in str(excinfo.value)


def test_invoices_none_data():
    """Test Invoices.from_dict with None data."""
    invoices = Invoices.from_dict(
        {
            "data": {
                "invoices": {
                    "previousPeriodInvoice": None,
                    "currentPeriodInvoice": None,
                    "upcomingPeriodInvoice": None,
                }
            }
        }
    )

    assert invoices.previous_period_invoice is None
    assert invoices.current_period_invoice is None
    assert invoices.upcoming_period_invoice is None


def test_price_and_pricedata_per_unit():
    """Test that per_unit property is parsed and exposed correctly on Price and PriceData models."""
    from python_frank_energie.models import Price, PriceData, PriceDataAvg

    price_dict = {
        "from": "2026-06-16T20:00:00.000Z",
        "till": "2026-06-16T21:00:00.000Z",
        "marketPrice": 0.052,
        "marketPriceTax": 0.01,
        "sourcingMarkupPrice": 0.005,
        "energyTaxPrice": 0.02,
        "perUnit": "KWH",
    }

    price = Price(price_dict, energy_type="gas")
    assert price.per_unit == "KWH"

    price_data = PriceData(prices=[price_dict], energy_type="gas")
    assert price_data.per_unit == "KWH"

    avg_price_data = PriceDataAvg(
        values=[price],
        total=0.087,
        market_price_with_tax_and_markup=0.067,
        market_markup_price=0.005,
        market_price_with_tax=0.062,
        market_price_tax=0.01,
        market_price=0.052,
    )
    assert avg_price_data.per_unit == "KWH"


def test_price_handles_null_tax_and_markup_fields():
    """Test Price tolerates marketPriceTax/sourcingMarkupPrice/energyTaxPrice being None.

    Regression test: France's public marketPrices response only populates
    marketPrice and perUnit, leaving the tax/markup breakdown fields as null.
    Price.__init__ previously assumed these were always numeric and crashed
    with `TypeError: unsupported operand type(s) for +: 'float' and 'NoneType'`.
    """
    from python_frank_energie.models import Price

    price_dict = {
        "from": "2026-07-21T22:00:00.000Z",
        "till": "2026-07-21T23:00:00.000Z",
        "marketPrice": 0.15423,
        "marketPriceTax": None,
        "sourcingMarkupPrice": None,
        "energyTaxPrice": None,
        "perUnit": "KWH",
    }

    price = Price(price_dict, energy_type="electricity")

    assert price.market_price == pytest.approx(0.15423)
    assert price.market_price_tax == pytest.approx(0.0)
    assert price.sourcing_markup_price == pytest.approx(0.0)
    assert price.energy_tax_price == pytest.approx(0.0)
    assert price.market_price_including_tax == pytest.approx(0.15423)
    assert price.market_price_including_tax_and_markup == pytest.approx(0.15423)


#
# Tests for EnodeCharger / ChargeState Models (regression: no-car scenario).
#
# When a charger has no vehicle attached, the Frank Energie API returns None
# for battery_capacity, battery_level, charge_limit, range, and is_fully_charged.
# Previously these crashed with TypeError (float(None)), causing the entire
# charger list to be silently swallowed by the exception handler in frank_energie.py.
#


_CHARGER_NO_CAR = {
    "canSmartCharge": True,
    "chargeSettings": {
        "calculatedDeadline": "2025-03-24T06:00:00.000Z",
        "capacity": 22,
        "deadline": None,
        "hourFriday": 420,
        "hourMonday": 420,
        "hourSaturday": 420,
        "hourSunday": 420,
        "hourThursday": 420,
        "hourTuesday": 420,
        "hourWednesday": 420,
        "id": "test-charger-id-001",
        "initialCharge": 0,
        "initialChargeTimestamp": "2024-11-21T19:00:15.396Z",
        "isSmartChargingEnabled": True,
        "isSolarChargingEnabled": False,
        "maxChargeLimit": 80,
        "minChargeLimit": 20,
    },
    "chargeState": {
        # All nullable fields are None — the API state when no car is attached.
        "batteryCapacity": None,
        "batteryLevel": None,
        "chargeLimit": None,
        "chargeRate": None,
        "chargeTimeRemaining": None,
        "isCharging": False,
        "isFullyCharged": None,
        "isPluggedIn": False,
        "lastUpdated": "2025-03-23T16:06:57.000Z",
        "powerDeliveryState": "UNPLUGGED",
        "range": None,
    },
    "id": "test-charger-id-001",
    "information": {"brand": "Wallbox", "model": "Pulsar Plus", "year": None},
    "interventions": [],
    "isReachable": True,
    "lastSeen": "2025-03-23T16:24:51.913Z",
}


@pytest.mark.parametrize(("is_charging", "is_plugged_in"), [(False, True), (True, True), (False, False), (True, False)])
def test_charge_state_fault_preserves_status_and_flags(
    is_charging: bool, is_plugged_in: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """Preserve the observed fault value without deriving independent flags."""
    data = {
        **_CHARGER_NO_CAR["chargeState"],
        "powerDeliveryState": "PLUGGED_IN:FAULT",
        "isCharging": is_charging,
        "isPluggedIn": is_plugged_in,
    }

    with caplog.at_level(logging.WARNING, logger="python_frank_energie.domain"):
        for _ in range(2):
            state = ChargeState.from_dict(data)
            assert state.power_delivery_state is PowerDeliveryState.PLUGGED_IN_FAULT
            assert json.dumps(state.power_delivery_state) == '"PLUGGED_IN:FAULT"'
            assert state["powerDeliveryState"] is PowerDeliveryState.PLUGGED_IN_FAULT
            assert state.is_charging is is_charging
            assert state.is_plugged_in is is_plugged_in

    assert not [
        record
        for record in caplog.records
        if record.name == "python_frank_energie.domain"
        and record.getMessage().startswith("Unknown PowerDeliveryState encountered:")
    ]


@pytest.mark.parametrize(
    "status_fields",
    [
        {},
        {"powerDeliveryState": None},
        {"powerDeliveryState": ""},
        {"powerDeliveryState": "UNKNOWN"},
        {"powerDeliveryState": "UNRECOGNIZED"},
    ],
)
def test_charge_state_unknown_status_fallback(status_fields: dict[str, str | None]) -> None:
    """Keep the existing fallback for missing, null, empty and unknown states."""
    data = dict(_CHARGER_NO_CAR["chargeState"])
    data.pop("powerDeliveryState")
    data.update(status_fields)

    assert ChargeState.from_dict(data).power_delivery_state is PowerDeliveryState.UNKNOWN


class TestChargeStateNoCarScenario:
    """Regression tests for EV charger with no car attached (nullable fields)."""

    def test_charge_state_from_dict_all_nullable_none(self):
        """ChargeState.from_dict must not crash when vehicle-specific fields are None."""
        state = ChargeState.from_dict(_CHARGER_NO_CAR["chargeState"])

        assert state.battery_capacity is None
        assert state.battery_level is None
        assert state.charge_limit is None
        assert state.charge_rate is None
        assert state.is_fully_charged is None
        assert state.range is None
        # Non-nullable fields should still be parsed correctly.
        assert state.is_charging is False
        assert state.is_plugged_in is False
        assert state.power_delivery_state == "UNPLUGGED"

    def test_enode_charger_from_dict_no_car(self):
        """EnodeCharger.from_dict must succeed when chargeState has all-None nullable fields."""
        charger = EnodeCharger.from_dict(_CHARGER_NO_CAR)

        assert charger.id == "test-charger-id-001"
        assert charger.can_smart_charge is True
        assert charger.is_reachable is True
        assert charger.charge_state.battery_capacity is None
        assert charger.charge_state.battery_level is None
        assert charger.charge_state.charge_limit is None
        assert charger.charge_state.range is None
        assert charger.charge_state.is_fully_charged is None
        assert charger.charge_state.power_delivery_state == "UNPLUGGED"

    def test_enode_chargers_from_dict_no_car(self):
        """EnodeChargers.from_dict must return a valid object for a no-car charger list."""
        chargers_obj = EnodeChargers.from_dict([_CHARGER_NO_CAR])

        assert len(chargers_obj.chargers) == 1
        charger = chargers_obj.chargers[0]
        assert charger.id == "test-charger-id-001"
        assert charger.charge_state.battery_level is None

    def test_enode_chargers_from_dict_empty_list(self):
        """EnodeChargers.from_dict with an empty list returns zero chargers."""
        chargers_obj = EnodeChargers.from_dict([])
        assert chargers_obj.chargers == []

    def test_charge_state_from_dict_with_car_attached(self):
        """ChargeState.from_dict must parse non-None values correctly when a car is attached."""
        data = {
            "batteryCapacity": 75.0,
            "batteryLevel": 60,
            "chargeLimit": 80,
            "chargeRate": 10.71,
            "chargeTimeRemaining": None,
            "isCharging": True,
            "isFullyCharged": False,
            "isPluggedIn": True,
            "lastUpdated": "2025-03-23T16:23:53.000Z",
            "powerDeliveryState": "PLUGGED_IN:CHARGING",
            "range": 250,
        }
        state = ChargeState.from_dict(data)

        assert state.battery_capacity == pytest.approx(75.0)
        assert state.battery_level == 60
        assert state.charge_limit == 80
        assert state.charge_rate == pytest.approx(10.71)
        assert state.is_fully_charged is False
        assert state.range == 250
        assert state.is_charging is True

    @pytest.mark.parametrize("deadline", [None, "missing"])
    def test_charge_settings_without_calculated_deadline(self, deadline) -> None:
        settings = dict(_CHARGER_NO_CAR["chargeSettings"])
        if deadline == "missing":
            settings.pop("calculatedDeadline")
        else:
            settings["calculatedDeadline"] = deadline

        assert ChargeSettings.from_dict(settings).calculated_deadline is None

    def test_enode_charger_accepts_missing_calculated_deadline(self) -> None:
        """Parse a charger when no charging schedule has a calculated deadline (issue #193)."""
        charger_data = {
            **_CHARGER_NO_CAR,
            "chargeSettings": {
                **_CHARGER_NO_CAR["chargeSettings"],
                "calculatedDeadline": None,
            },
        }

        charger = EnodeCharger.from_dict(charger_data)

        assert charger.charge_settings.calculated_deadline is None


class TestEnergyCategory:
    """Tests for the EnergyCategory model, specifically around null-handling for Issue #79."""

    @pytest.mark.parametrize("require_details", [False, True])
    def test_null_category_remains_absent(self, require_details: bool) -> None:
        """Keep an absent product distinct from one reporting zero usage."""
        assert EnergyCategory.from_dict(None, require_details=require_details) is None

    def test_energy_category_with_valid_usage_and_costs(self):
        """Test parsing when usageTotal and costsTotal are populated floats."""
        data = {
            "usageTotal": 12.34,
            "costsTotal": 5.67,
            "unit": "KWH",
            "items": [],
        }
        category = EnergyCategory.from_dict(data)
        assert category.usage_total == pytest.approx(12.34)
        assert category.costs_total == pytest.approx(5.67)
        assert category.unit == "KWH"

    def test_energy_category_with_none_values(self):
        """Test parsing when usageTotal and costsTotal are None (Issue #79)."""
        data = {
            "usageTotal": None,
            "costsTotal": None,
            "unit": "KWH",
            "items": [],
        }
        category = EnergyCategory.from_dict(data)
        assert category.usage_total is None
        assert category.costs_total is None
        assert category.unit == "KWH"

    def test_energy_category_with_missing_keys(self):
        """Test parsing when usageTotal and costsTotal are missing (Issue #79)."""
        data = {
            "unit": "KWH",
            "items": [],
        }
        category = EnergyCategory.from_dict(data)
        assert category.usage_total is None
        assert category.costs_total is None
        assert category.unit == "KWH"


def test_smart_battery_settings_from_dict_defensive_parsing_unknown_enum_values() -> None:
    """SmartBatterySettings.from_dict should defensively map unexpected upstream enum values to UNKNOWN."""
    raw = {
        "batteryMode": "WRONG_MODE",
        "imbalanceTradingStrategy": "WRONG_STRATEGY",
        "selfConsumptionTradingThresholdPrice": 0.25,
    }

    settings = SmartBatterySettings.from_dict(raw)

    assert settings.battery_mode is SmartBatteryMode.UNKNOWN
    assert settings.imbalance_trading_strategy is SmartBatteryImbalanceStrategy.UNKNOWN
    assert settings.self_consumption_trading_threshold_price == pytest.approx(0.25)


@pytest.mark.parametrize(
    ("raw_algorithm", "expected"),
    [
        ("T1", SmartBatteryTradingAlgorithm.T1),
        ("T2", SmartBatteryTradingAlgorithm.T2),
        ("T3", SmartBatteryTradingAlgorithm.T3),
        ("t3", SmartBatteryTradingAlgorithm.T3),
        ("T4", SmartBatteryTradingAlgorithm.UNKNOWN),
        (None, None),
    ],
)
def test_smart_battery_settings_from_dict_trading_algorithm(
    raw_algorithm: str | None, expected: SmartBatteryTradingAlgorithm | None
) -> None:
    """Known algorithms parse case-insensitively; future codes use UNKNOWN and missing codes stay None."""
    settings = SmartBatterySettings.from_dict({"batteryMode": "IMBALANCE_TRADING", "tradingAlgorithm": raw_algorithm})

    assert settings is not None
    assert settings.trading_algorithm is expected


def test_smart_battery_settings_positional_order_is_unchanged() -> None:
    """New fields are appended so existing positional construction keeps its meaning."""
    created = datetime(2026, 1, 1, tzinfo=UTC)
    updated = datetime(2026, 1, 2, tzinfo=UTC)

    settings = SmartBatterySettings(None, None, None, None, created, updated)

    assert settings.created_at == created
    assert settings.updated_at == updated
    assert settings.trading_algorithm is None


def test_smart_battery_settings_from_dict_congestion_mode() -> None:
    """CONGESTION is a known battery mode in the Frank Energie app's GraphQL enum."""
    settings = SmartBatterySettings.from_dict({"batteryMode": "CONGESTION"})

    assert settings is not None
    assert settings.battery_mode is SmartBatteryMode.CONGESTION


def test_smart_battery_adjustable_settings_unknown_codes_and_omitted_blocks() -> None:
    """Unknown option codes map to UNKNOWN; omitted blocks and options stay empty rather than invented."""
    settings = SmartBatteryAdjustableSettings.from_dict(
        {
            "batteryMode": {
                "current": "NEW_MODE",
                "updatable": False,
                "options": [{"code": "NEW_MODE", "selectable": False}],
                "pending": "TRADING",
                "pendingValueEffectiveFrom": "2026-11-05T23:00:00.000Z",
            },
            "imbalanceTradingStrategy": {"current": None, "updatable": True, "options": None},
        }
    )

    assert settings.battery_mode is not None
    assert settings.battery_mode.current is SmartBatteryMode.UNKNOWN
    assert settings.battery_mode.options[0].code is SmartBatteryMode.UNKNOWN
    assert settings.battery_mode.pending is SmartBatteryMode.TRADING
    assert settings.battery_mode.pending_value_effective_from == datetime(2026, 11, 5, 23, tzinfo=UTC)
    assert settings.imbalance_trading_strategy is not None
    assert settings.imbalance_trading_strategy.current is None
    assert settings.imbalance_trading_strategy.options == []
    assert settings.self_consumption_trading_threshold_price is None
    assert settings.locked_for_updates_till is None


@pytest.fixture
def in_timezone(monkeypatch):
    """Run the test body under a fixed process timezone, then restore it.

    ``monkeypatch`` rolls back ``$TZ`` on teardown but not libc's cached zone,
    so undo it here and re-sync with an extra ``tzset()``.
    """
    import time

    if not hasattr(time, "tzset"):  # pragma: no cover - Windows
        pytest.skip("time.tzset is required to pin the timezone")

    def _set(tz: str) -> None:
        monkeypatch.setenv("TZ", tz)
        time.tzset()

    yield _set
    monkeypatch.undo()
    time.tzset()


def test_smart_battery_session_date_only_is_pinned_to_utc(in_timezone) -> None:
    """A date-only session date resolves to UTC midnight regardless of host tz.

    ``.astimezone(UTC)`` on the naive value would shift it by the machine's
    offset (e.g. ``2024-05-01`` became ``2024-04-30T22:00Z`` on UTC+2 hosts,
    passing on UTC-only CI while breaking everywhere else).
    """
    in_timezone("Europe/Amsterdam")

    session = SmartBatterySession.from_dict(
        {"date": "2024-05-01", "cumulativeResult": 1.5, "result": 0.5, "status": "COMPLETED"}
    )

    assert session.date == datetime(2024, 5, 1, tzinfo=UTC)


def test_price_data_add_preserves_metadata() -> None:
    """Test that PriceData.__add__ preserves metadata from the left operand."""
    from python_frank_energie.models import PriceData

    # Create two PriceData objects with different metadata
    left = PriceData(
        prices=[],
        energy_type="electricity",
        gas_unit="m3",
        elec_unit="kWh",
        gas_resolution="PT60M",
        elec_resolution="PT15M",
        resolution_minutes=15,
    )

    right = PriceData(
        prices=[],
        energy_type="electricity",
        gas_unit=None,
        elec_unit=None,
        gas_resolution=None,
        elec_resolution=None,
        resolution_minutes=15,
    )

    # Merge them
    merged = left + right

    # Assert that the left operand's metadata is preserved
    assert merged.energy_type == "electricity"
    assert merged.gas_unit == "m3"
    assert merged.elec_unit == "kWh"
    assert merged.gas_resolution == "PT60M"
    assert merged.elec_resolution == "PT15M"
    assert merged.resolution_minutes == 15


def test_price_data_add_validates_metadata() -> None:
    """Test that PriceData.__add__ validates metadata compatibility."""
    import pytest

    from python_frank_energie.models import PriceData

    left = PriceData(prices=[], energy_type="electricity", resolution_minutes=15)
    right_diff_res = PriceData(prices=[], energy_type="electricity", resolution_minutes=60)
    right_diff_type = PriceData(prices=[], energy_type="gas", resolution_minutes=15)

    with pytest.raises(ValueError, match="Cannot merge PriceData with different resolutions"):
        _ = left + right_diff_res

    with pytest.raises(ValueError, match="Cannot merge PriceData with different energy types"):
        _ = left + right_diff_type


def test_price_for_current_quarter_hour_matches_current_interval() -> None:
    """Price.for_current_quarter_hour is true for the active 15-minute price."""
    from python_frank_energie.models import Price

    active_price = Price(
        {
            "from": "2026-07-19T22:15:00.000Z",
            "till": "2026-07-19T22:30:00.000Z",
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        }
    )
    upcoming_price = Price(
        {
            "from": "2026-07-19T22:30:00.000Z",
            "till": "2026-07-19T22:45:00.000Z",
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        }
    )

    with freeze_time("2026-07-19T22:20:00Z"):
        assert active_price.for_current_quarter_hour is True
        assert active_price.for_current_quarter_hour == active_price.for_now
        assert upcoming_price.for_current_quarter_hour is False


def test_price_data_derives_resolution_minutes_from_entry_spacing() -> None:
    """PriceData must derive resolution_minutes from the actual entry spacing.

    Regression test: PriceData previously always defaulted resolution_minutes
    to 60, regardless of the real interval length of the price entries it was
    constructed from. This made every live-fetched PT15M price series silently
    report itself as PT60M, which broke downstream resolution-validity checks
    (e.g. in the Home Assistant integration's disk-cache freshness check).
    """
    from python_frank_energie.models import PriceData

    quarter_hourly = [
        {
            "from": "2026-07-19T22:00:00.000Z",
            "till": "2026-07-19T22:15:00.000Z",
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        },
        {
            "from": "2026-07-19T22:15:00.000Z",
            "till": "2026-07-19T22:30:00.000Z",
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        },
    ]
    hourly = [
        {
            "from": "2026-07-19T22:00:00.000Z",
            "till": "2026-07-19T23:00:00.000Z",
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        },
    ]

    assert PriceData(quarter_hourly, energy_type="electricity").resolution_minutes == 15
    assert PriceData(hourly, energy_type="electricity").resolution_minutes == 60

    # No entries to derive from: keeps the default / explicitly passed value.
    assert PriceData([], energy_type="gas").resolution_minutes == 60
    assert PriceData([], energy_type="gas", resolution_minutes=15).resolution_minutes == 15


def test_price_data_resolution_derivation_ignores_outlier_first_entry() -> None:
    """A malformed/outlier first entry must not solely determine resolution_minutes.

    Regression test: derivation previously only inspected price_data[0], so a
    single irregular first entry (e.g. a 60-minute span in an otherwise PT15M
    series) would silently set the wrong resolution for the whole series.
    Derivation now takes the smallest positive interval across all entries.
    """
    from python_frank_energie.models import PriceData

    irregular = [
        {
            "from": "2026-07-19T22:00:00.000Z",
            "till": "2026-07-19T23:00:00.000Z",  # outlier: 60 minutes
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        },
        {
            "from": "2026-07-19T23:00:00.000Z",
            "till": "2026-07-19T23:15:00.000Z",  # 15 minutes
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        },
        {
            "from": "2026-07-19T23:15:00.000Z",
            "till": "2026-07-19T23:30:00.000Z",  # 15 minutes
            "marketPrice": 0.1,
            "marketPriceTax": 0.02,
            "sourcingMarkupPrice": 0.01,
            "energyTaxPrice": 0.1,
        },
    ]

    assert PriceData(irregular, energy_type="electricity").resolution_minutes == 15


def test_market_prices_from_dict_derives_resolution_minutes() -> None:
    """MarketPrices.from_dict must produce PriceData with the correct resolution.

    Regression test for the real-world bug: a live PT15M marketPrices response
    previously resulted in PriceData.resolution_minutes == 60 because
    MarketPrices._parse_prices never passed resolution_minutes when
    constructing PriceData.
    """
    response = {
        "data": {
            "marketPrices": {
                "electricityPrices": [
                    {
                        "from": "2026-07-19T22:00:00.000Z",
                        "till": "2026-07-19T22:15:00.000Z",
                        "marketPrice": 0.1,
                        "marketPriceTax": 0.02,
                        "sourcingMarkupPrice": 0.01,
                        "energyTaxPrice": 0.1,
                    },
                    {
                        "from": "2026-07-19T22:15:00.000Z",
                        "till": "2026-07-19T22:30:00.000Z",
                        "marketPrice": 0.1,
                        "marketPriceTax": 0.02,
                        "sourcingMarkupPrice": 0.01,
                        "energyTaxPrice": 0.1,
                    },
                ],
                "gasPrices": [],
            }
        }
    }

    market_prices = MarketPrices.from_dict(response)

    assert market_prices.electricity.resolution_minutes == 15


_QUARTER_HOUR_PRICE_DATA = [
    {"from": "2026-07-19T22:00:00.000Z", "till": "2026-07-19T22:15:00.000Z", "marketPrice": 0.1},
    {"from": "2026-07-19T22:15:00.000Z", "till": "2026-07-19T22:30:00.000Z", "marketPrice": 0.2},
    {"from": "2026-07-19T22:30:00.000Z", "till": "2026-07-19T22:45:00.000Z", "marketPrice": 0.3},
]


@freeze_time("2026-07-19 22:17:42")
def test_quarter_hour_helpers() -> None:
    """Price and PriceData expose previous/current/next quarter-hour helpers."""
    from python_frank_energie.models import PriceData

    price_data = PriceData(_QUARTER_HOUR_PRICE_DATA, energy_type="electricity")
    previous, current, next_ = price_data.price_data

    assert previous.for_previous_quarter_hour
    assert current.for_current_quarter_hour
    assert next_.for_next_quarter_hour
    assert not current.for_previous_quarter_hour
    assert not current.for_next_quarter_hour

    assert price_data.previous_quarter_hour is previous
    assert price_data.current_quarter_hour is current
    assert price_data.next_quarter_hour is next_


@freeze_time("2026-07-19 22:15:00")
def test_quarter_hour_helpers_on_interval_boundary() -> None:
    """On an exact 15-minute boundary each lookup lands on an interval start.

    Intervals are half-open ``[date_from, date_till)``: at 22:15:00 the current
    probe sits on the second interval's start, and the -15/+15 min probes sit on
    the first and third starts.
    """
    from python_frank_energie.models import PriceData

    price_data = PriceData(_QUARTER_HOUR_PRICE_DATA, energy_type="electricity")
    first, second, third = price_data.price_data

    assert price_data.previous_quarter_hour is first
    assert price_data.current_quarter_hour is second
    assert price_data.next_quarter_hour is third


@freeze_time("2026-07-20 09:00:00")
def test_quarter_hour_helpers_return_none_outside_price_data() -> None:
    """The lookups fall back to None when no interval covers the probe."""
    from python_frank_energie.models import PriceData

    price_data = PriceData(_QUARTER_HOUR_PRICE_DATA, energy_type="electricity")

    assert price_data.previous_quarter_hour is None
    assert price_data.current_quarter_hour is None
    assert price_data.next_quarter_hour is None


@freeze_time("2026-07-19 22:17:42")
def test_quarter_hour_lookups_sample_the_clock_once() -> None:
    """Each PriceData quarter-hour lookup must read the clock once, not per interval.

    Evaluating ``datetime.now()`` inside the generator (once per ``Price``) lets
    the sampled instant cross a 15-minute boundary mid-scan on a slow host and
    select the wrong interval. ``freeze_time`` cannot catch that because it
    returns an identical instant on every call, so spy on the call count.
    """
    from python_frank_energie import models

    price_data = models.PriceData(_QUARTER_HOUR_PRICE_DATA, energy_type="electricity")

    for lookup in ("previous_quarter_hour", "current_quarter_hour", "next_quarter_hour"):
        spy = Mock(wraps=models.datetime.now)
        with patch.object(models.datetime, "now", spy):
            assert getattr(price_data, lookup) is not None
        assert spy.call_count == 1, lookup


def test_enode_charger_accepts_missing_calculated_deadline() -> None:
    """Parse a charger when no charging schedule has a calculated deadline (issue #193)."""
    charger_data = {
        **_CHARGER_NO_CAR,
        "chargeSettings": {
            **_CHARGER_NO_CAR["chargeSettings"],
            "calculatedDeadline": None,
        },
    }

    charger = EnodeCharger.from_dict(charger_data)

    assert charger.charge_settings.calculated_deadline is None
    assert charger.charge_state.battery_level is None
    assert charger.charge_state.is_charging is False
