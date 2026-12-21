"""Synthetic request and parser regressions for the Android Insights selections."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, patch
from zoneinfo import ZoneInfo

import pytest

from python_frank_energie import FrankEnergie, PeriodUsageAndCosts, WeightedAveragePrices
from python_frank_energie.exceptions import AuthRequiredException, FrankEnergieException, NetworkError, RequestException

_LOCAL = ZoneInfo("Europe/Amsterdam")


def _interval(month: int) -> dict[str, str]:
    """Create a synthetic month bounded by local midnights, including offset changes."""
    start = datetime(2025, month, 1, tzinfo=_LOCAL)
    end = datetime(2025, month + 1, 1, tzinfo=_LOCAL) if month < 12 else datetime(2026, 1, 1, tzinfo=_LOCAL)
    return {
        "date": start.date().isoformat(),
        "from": start.astimezone(UTC).isoformat(),
        "till": end.astimezone(UTC).isoformat(),
        "granularity": "synthetic-interval",
    }


def _price_result(months: tuple[int, ...]) -> dict[str, Any]:
    """Keep annual averages deliberately different from the individual prices."""
    prices = {"averageMarketPrice": -0.07, "averageMarketPricePlus": 0.0, "averageAllInPrice": -0.01, "perUnit": "KWH"}
    return {
        "_id": "annual-prices",
        "gas": None,
        "electricity": {
            **prices,
            "averageAllInPrice": 0.12,
            "items": [{"_id": str(month), **_interval(month), **prices} for month in months],
        },
        "feedIn": {**prices, "perUnit": "unknown-unit", "averageAllInPrice": None, "items": []},
    }


def _usage_result(months: tuple[int, ...]) -> dict[str, Any]:
    """Model provisional scalars without asserting that providers use a particular type."""
    return {
        "_id": "annual-usage",
        "gas": None,
        "electricity": {
            "usageTotal": 0,
            "costsTotal": None,
            "costsTotalProvisional": False,
            "unit": "KWH",
            "items": [
                {**_interval(month), "usage": 0, "costs": -0.5, "costsProvisional": "pending", "unit": "KWH"}
                for month in months
            ],
        },
        "feedIn": {"usageTotal": 2, "costsTotal": 0, "costsTotalProvisional": None, "unit": "KWH", "items": []},
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("months", [tuple(range(1, 13)), (1, 3, 10)])
async def test_one_call_per_annual_operation_preserves_intervals(months: tuple[int, ...]) -> None:
    """Preserve partial years, negative and zero values and local month boundaries exactly."""
    client = FrankEnergie(auth_token="synthetic-token")
    responses = [
        {"data": {"weightedAveragePrices": _price_result(months)}},
        {"data": {"periodUsageAndCosts": _usage_result(months)}},
    ]
    with patch.object(client, "_query", new_callable=AsyncMock, side_effect=responses) as send:
        prices = await client.weighted_average_prices_for_year("site-a", year="2025")
        usage = await client.period_usage_and_costs("site-a", start_date="2025", include_details=True)

    _assert_annual_documents(send)
    _assert_annual_categories(prices, usage)
    assert prices.electricity is not None
    assert usage.electricity is not None
    for month, price, entry in zip(months, prices.electricity.items, usage.electricity.items, strict=True):
        expected = _interval(month)
        assert price.from_time == entry.from_time == expected["from"]
        assert price.till_time == entry.till_time == expected["till"]
        assert price.date == entry.date == expected["date"]
        assert price.granularity == entry.granularity == "synthetic-interval"
        assert price.average_all_in_price == -0.01
        assert price.average_market_price == -0.07
        assert price.average_market_price_plus == 0
        assert entry.usage == 0
        assert entry.costs == -0.5
        assert entry.costs_provisional == "pending"


def _assert_annual_documents(send: AsyncMock) -> None:
    """Check both complete selections and the exact operation count."""
    assert send.await_count == 2
    for call, root in zip(send.await_args_list, ("weightedAveragePrices", "periodUsageAndCosts"), strict=True):
        query = call.args[0]
        assert query.variables == {"date": "2025", "siteReference": "site-a"}
        assert f"query {query.operation_name}($date: String!, $siteReference: String!)" in query.query
        assert f"{root}(date: $date, siteReference: $siteReference)" in query.query
        assert query.query.count("granularity") == 3
        assert "site-a" not in query.query
    price_query, usage_query = (call.args[0] for call in send.await_args_list)
    assert price_query.operation_name == "WeightedAveragePrices"
    assert price_query.query.count("averageAllInPrice") == 6
    assert usage_query.operation_name == "PeriodUsageAndCosts"
    assert usage_query.query.count("costsTotalProvisional") == 3
    assert usage_query.query.count("costsProvisional") == 3


def _assert_annual_categories(prices: WeightedAveragePrices, usage: PeriodUsageAndCosts) -> None:
    """Check nullable gas, empty feed-in intervals and the reported electricity totals."""
    assert prices.gas is None
    assert usage.gas is None
    assert prices.feed_in is not None
    assert prices.feed_in.items == []
    assert prices.feed_in.average_all_in_price is None
    assert prices.feed_in.per_unit == "unknown-unit"
    assert usage.feed_in is not None
    assert usage.feed_in.usage_total == 2
    assert usage.feed_in.items == []
    assert usage.feed_in.costs_total_provisional is None
    assert usage.electricity is not None
    assert usage.electricity.usage_total == 0
    assert usage.electricity.costs_total is None
    assert usage.electricity.costs_total_provisional is False
    assert prices.electricity is not None
    assert prices.electricity.average_all_in_price == 0.12


@pytest.mark.asyncio
async def test_existing_queries_only_select_new_fields_when_requested() -> None:
    """Keep legacy keyword arguments and queries usable with the old response shape."""
    client = FrankEnergie(auth_token="synthetic-token")
    result = _price_result((3,))
    result["electricity"]["items"][0]["granularity"] = None
    responses = [
        {"data": {"periodUsageAndCosts": {"_id": "legacy", "gas": {"unit": "M3"}}}},
        {"data": {"weightedAveragePrices": result}},
    ]
    with patch.object(client, "_query", new_callable=AsyncMock, side_effect=responses) as send:
        usage = await client.period_usage_and_costs("site-b", "2025")
        prices = await client.weighted_average_prices("site-b", month="2025-03", include_details=True)
    legacy, detailed = (call.args[0] for call in send.await_args_list)
    assert legacy.variables == {"date": "2025", "siteReference": "site-b"}
    assert "Provisional" not in legacy.query
    assert "granularity" not in legacy.query
    assert usage.gas is not None
    assert usage.gas.items == []
    assert usage.gas.costs_total_provisional is None
    assert detailed.variables == {"date": "2025-03", "siteReference": "site-b"}
    assert "averageAllInPrice" in detailed.query
    assert prices.electricity is not None
    assert prices.electricity.items[0].granularity is None


@pytest.mark.asyncio
@pytest.mark.parametrize("year", ["0000", "2025-01", "2025-01-01", " 2025", "２０２５", "", None, 2025, True])
async def test_invalid_year_sends_nothing(year: Any) -> None:
    """Accept an exact four-digit calendar year only."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", new_callable=AsyncMock) as send, pytest.raises(ValueError, match="year"):
        await client.weighted_average_prices_for_year("site-a", year)
    send.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("period", ["0000", "0000-01", "2025-13", "2025-02-29", "２０２５", 2025, True])
async def test_invalid_usage_period_sends_nothing(period: Any) -> None:
    """Reject invalid calendar years and months before requesting usage."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", new_callable=AsyncMock) as send, pytest.raises(ValueError, match="start_date"):
        await client.period_usage_and_costs("site-a", period, include_details=True)
    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_annual_authentication_and_arguments() -> None:
    """Check authentication, site and option types before sending either request."""
    with pytest.raises(AuthRequiredException):
        await FrankEnergie().weighted_average_prices_for_year("site-a", "2025")
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", new_callable=AsyncMock) as send:
        with pytest.raises(ValueError, match="site_reference"):
            await client.weighted_average_prices_for_year("  ", "2025")
        with pytest.raises(ValueError, match="include_details"):
            await client.weighted_average_prices("site-a", "2025-03", include_details="false")
        with pytest.raises(ValueError, match="include_details"):
            await client.period_usage_and_costs("site-a", "2025", include_details=1)
    send.assert_not_awaited()


@pytest.mark.parametrize("value", [True, float("inf"), float("nan"), "0.12", {}, 10**400])
def test_bad_all_in_prices_are_not_silently_discarded(value: object) -> None:
    """Check the same strict numeric rules for all three price types."""
    result = _price_result((1,))
    result["electricity"]["items"][0]["averageAllInPrice"] = value
    with pytest.raises(RequestException, match="averageAllInPrice"):
        WeightedAveragePrices.from_dict({"data": {"weightedAveragePrices": result}}, require_details=True)


@pytest.mark.parametrize("key", ["gas", "items", "averageAllInPrice", "granularity"])
def test_detailed_price_keys_must_be_present(key: str) -> None:
    """Require the requested fields even when their value can be null."""
    result = _price_result((1,))
    targets = {"gas": result, "items": result["electricity"], "averageAllInPrice": result["electricity"]}
    del targets.get(key, result["electricity"]["items"][0])[key]
    with pytest.raises(RequestException, match=key):
        WeightedAveragePrices.from_dict({"data": {"weightedAveragePrices": result}}, require_details=True)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("items", None),
        ("items", [None]),
        ("usage", None),
        ("usage", 10**400),
        ("usageTotal", "0"),
        ("costsTotalProvisional", {}),
        ("unit", False),
        ("usage", True),
        ("costs", float("inf")),
        ("costsProvisional", []),
        ("costsProvisional", float("nan")),
        ("granularity", 0),
        ("date", None),
    ],
)
def test_invalid_usage_values_are_rejected(field: str, value: object) -> None:
    """Reject malformed detail responses without disclosing any payload."""
    result = _usage_result((1,))
    category = result["electricity"]
    target = category if field in category else category["items"][0]
    target[field] = value
    with pytest.raises((RequestException, ValueError)) as raised:
        PeriodUsageAndCosts.from_dict({"data": {"periodUsageAndCosts": result}}, require_details=True)
    assert "annual-usage" not in str(raised.value)


@pytest.mark.parametrize(
    "key", ["gas", "items", "costsTotalProvisional", "costsProvisional", "granularity", "usage", "from"]
)
def test_missing_detailed_usage_fields_fail(key: str) -> None:
    """Distinguish a missing product, item list or provisional field from a null value."""
    result = _usage_result((1,))
    category = result["electricity"]
    target = result if key == "gas" else category if key in category else category["items"][0]
    del target[key]
    with pytest.raises((RequestException, ValueError), match=key):
        PeriodUsageAndCosts.from_dict({"data": {"periodUsageAndCosts": result}}, require_details=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [asyncio.CancelledError(), NetworkError("offline")])
async def test_no_monthly_retry_after_annual_failure(error: BaseException) -> None:
    """Keep original exceptions and the historical usage wrapper, even on cancellation."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", new_callable=AsyncMock, side_effect=error) as send:
        with pytest.raises(type(error)) as price_failure:
            await client.weighted_average_prices_for_year("site-a", "2025")
        assert price_failure.value is error
        expected = asyncio.CancelledError if isinstance(error, asyncio.CancelledError) else FrankEnergieException
        with pytest.raises(expected) as usage_failure:
            await client.period_usage_and_costs("site-a", "2025", include_details=True)
        if isinstance(error, asyncio.CancelledError):
            assert usage_failure.value is error
        else:
            assert usage_failure.value.__cause__ is error
    assert send.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("detailed", [False, True])
async def test_null_usage_root_is_a_request_failure(detailed: bool) -> None:
    """Keep usage exceptions distinct from a successful empty product."""
    client = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(client, "_query", new_callable=AsyncMock, return_value={"data": {"periodUsageAndCosts": None}}),
        pytest.raises(FrankEnergieException, match="Could not retrieve usage") as raised,
    ):
        await client.period_usage_and_costs("site-a", "2025", include_details=detailed)
    if detailed:
        assert isinstance(raised.value.__cause__, RequestException)


def test_detailed_usage_rejects_malformed_containers() -> None:
    """Reject missing data and invalid category shapes before accepting any numbers."""
    with pytest.raises(RequestException, match="PeriodUsageAndCosts"):
        PeriodUsageAndCosts.from_dict(None, require_details=True)
    with pytest.raises(RequestException, match="data"):
        PeriodUsageAndCosts.from_dict({}, require_details=True)
    result = _usage_result((1,))
    result["gas"] = []
    with pytest.raises(ValueError, match="category"):
        PeriodUsageAndCosts.from_dict({"data": {"periodUsageAndCosts": result}}, require_details=True)


@pytest.mark.parametrize("message", ["unknown", "", "  "])
def test_detailed_usage_rejects_graphql_errors_even_when_data_is_usable(message: str) -> None:
    """The detailed selection requires an error-free response."""
    result = {"data": {"periodUsageAndCosts": _usage_result((1,))}, "errors": [{"message": message}]}
    with pytest.raises(RequestException, match="PeriodUsageAndCosts"):
        PeriodUsageAndCosts.from_dict(result, require_details=True)


@pytest.mark.parametrize("errors", [None, "invalid", [None], [{}], [{"message": 1}], [{"message": None}]])
def test_legacy_usage_rejects_malformed_error_entries(errors: object) -> None:
    """Do not confuse malformed error containers with ordinary unknown provider messages."""
    result = {"data": {"periodUsageAndCosts": _usage_result((1,))}, "errors": errors}
    with pytest.raises(RequestException, match="PeriodUsageAndCosts"):
        PeriodUsageAndCosts.from_dict(result)
