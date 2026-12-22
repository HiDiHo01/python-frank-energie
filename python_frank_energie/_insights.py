"""Read-only Insights selections and validation shared across price and usage results."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

from ._model_support import _safe_float
from .exceptions import RequestException

if TYPE_CHECKING:
    from collections.abc import Mapping

# The mobile document selects provisional fields without identifying their scalar type.
type ProvisionalValue = bool | int | float | str | None


def weighted_prices_document(*, include_details: bool) -> str:
    """Select the same price fields for each product, preserving the legacy default."""
    prices = "averageMarketPrice averageMarketPricePlus"
    if include_details:
        prices += " averageAllInPrice"
    granularity = "granularity" if include_details else ""
    fields = f"{prices} perUnit items {{ _id date from till {granularity} {prices} perUnit }}"
    return f"""
        query WeightedAveragePrices($date: String!, $siteReference: String!) {{
            weightedAveragePrices(date: $date, siteReference: $siteReference) {{
                _id
                gas {{ {fields} }}
                electricity {{ {fields} }}
                feedIn {{ {fields} }}
            }}
        }}
    """


def period_usage_document(*, include_details: bool) -> str:
    """Use the app selection on opt-in and retain the original fields otherwise."""
    if include_details:
        fields = """
            usageTotal costsTotal costsTotalProvisional unit
            items { date from till granularity usage costs costsProvisional unit }
        """
    else:
        fields = """
            usageTotal costsTotal unit
            items { date from till usage costs unit __typename }
            __typename
        """
    typename = "" if include_details else "__typename"
    return f"""
        query PeriodUsageAndCosts($date: String!, $siteReference: String!) {{
            periodUsageAndCosts(date: $date, siteReference: $siteReference) {{
                _id
                gas {{ {fields} }}
                electricity {{ {fields} }}
                feedIn {{ {fields} }}
                {typename}
            }}
            {typename}
        }}
    """


def granularity(data: Mapping[str, object], *, required: bool) -> str | None:
    """Preserve provider granularity strings without assuming an interval."""
    if required and "granularity" not in data:
        raise RequestException("Missing 'granularity' in Insights item.")
    value = data.get("granularity")
    if value is None or (isinstance(value, str) and value.strip()):
        return value
    raise RequestException("Invalid 'granularity' in Insights item.")


def provisional_value(data: Mapping[str, object], field: str, *, required: bool) -> ProvisionalValue:
    """Keep unknown provisional scalars unchanged without inferring an amount or flag."""
    if required and field not in data:
        raise RequestException(f"Missing '{field}' in PeriodUsageAndCosts.")
    value = data.get(field)
    if value is None or isinstance(value, (str, int)) or (isinstance(value, float) and math.isfinite(value)):
        return value
    raise RequestException(f"Invalid '{field}' in PeriodUsageAndCosts.")


def usage_text(data: Mapping[str, object], key: str, *, strict: bool) -> str:
    """Validate newly requested usage results while preserving legacy string conversion."""
    if key not in data:
        raise ValueError(f"Missing '{key}' in PeriodUsageAndCosts.")
    value = data[key]
    if strict and (not isinstance(value, str) or not value.strip()):
        raise ValueError(f"Invalid '{key}' in PeriodUsageAndCosts.")
    return str(value)


def usage_number(data: Mapping[str, object], key: str, *, strict: bool) -> float | None:
    """Preserve nullable totals and require finite JSON numbers in detailed results."""
    if strict and key not in data:
        raise ValueError(f"Missing '{key}' in PeriodUsageAndCosts.")
    value = data.get(key)
    if value is None:
        return None
    if strict and (isinstance(value, bool) or not isinstance(value, (int, float))):
        raise ValueError(f"Invalid '{key}' in PeriodUsageAndCosts.")
    try:
        result = _safe_float(value)
    except OverflowError:
        raise ValueError(f"Out-of-range '{key}' in PeriodUsageAndCosts.") from None
    if strict and result is None:
        raise ValueError(f"Non-finite '{key}' in PeriodUsageAndCosts.")
    return result
