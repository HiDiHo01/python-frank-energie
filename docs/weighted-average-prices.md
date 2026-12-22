# Weighted average prices

The asynchronous `FrankEnergie.weighted_average_prices(site_reference, month)`
operation uses the provider's **WeightedAveragePrices** GraphQL selection.
It retrieves *reported* weighted market prices for the three categories
`gas`, `electricity` and `feedIn`, with individual subperiod items.
The library does not calculate or recompute these averages.

## Request

The observed GraphQL request used `date: "2025-03"` (a calendar-month
string) and a site reference. The public method validates the `YYYY-MM`
format, calendar month, and nonempty site reference before the request.
The exact range of other date formats accepted by the provider is unknown.

```python
async with FrankEnergie() as api:
    await api.login(username, password)
    prices = await api.weighted_average_prices(
        site_reference=site_reference,
        month="2025-03",
    )
```

Pass credentials and site references securely at runtime. The method requires
authentication, sends a request through the existing shared GraphQL transport,
and preserves existing network, authentication, rate-limit and
cancellation error classifications. Weighted-price failures are redacted
before the shared HTTP and GraphQL transport can log provider details.
Known GraphQL validation failures retain their exception class. Unknown
GraphQL errors are rejected without exposing upstream response content;
known failures retain their order of precedence. A malformed JSON body,
an unexpected JSON content type, or an invalid GraphQL `errors` container
raises a privacy-safe `RequestException` for this operation. Errors in
automatic `RenewToken` requests are redacted at the same transport boundary,
while recognized authentication, refresh-token and rate-limit categories
retain their existing classifications.

## Annual Insights

Pass credentials and a site reference at runtime. Both reads below send
`date: "2025"` and the selected site as GraphQL variables.

```python
from python_frank_energie import FrankEnergie, PeriodUsageAndCosts, WeightedAveragePrices


async def annual_insights(
    username: str, password: str, site_reference: str
) -> tuple[WeightedAveragePrices, PeriodUsageAndCosts]:
    """Read the site's reported prices and usage for 2025."""
    async with FrankEnergie() as api:
        await api.login(username, password)
        prices = await api.weighted_average_prices_for_year(site_reference, year="2025")
        usage = await api.period_usage_and_costs(site_reference, start_date="2025", include_details=True)
        return prices, usage
```

Each method sends one Insights request. Login is separate, and the client
can send a `RenewToken` request before either read if the access token
needs renewal. The SDK preserves the provider's order and
any gaps, including partial years. Use the original `from_time` and
`till_time` values when assigning a period to a local month. Local midnight
on 1 January in Amsterdam can be 23:00 UTC on 31 December. The SDK leaves
import, feed-in and gas separate and never estimates missing consumption.

`weighted_average_prices` still requires `month="YYYY-MM"`. Pass
`include_details=True` for its detailed selection. The annual price method
always requests details. The existing usage method accepts `YYYY`, `YYYY-MM`
or `YYYY-MM-DD`. Both existing methods retain their original selection by
default. The additional attributes default to `None` on legacy results.
The two usage modes differ when the provider returns incomplete data.

- The default usage read accepts missing categories and treats missing or
  null `items` as an empty list. It keeps usable data alongside well-formed,
  unclassified GraphQL errors after the transport checks for known failures.
  The error message may be an empty or whitespace-only string. A missing
  or non-string message fails validation.
- Detailed usage requires every selected key, a list of items for each
  populated category and an error-free GraphQL response. Null categories,
  totals, provisional fields and granularity are preserved. Each usage
  item requires finite numeric `usage` and `costs`, including genuine zero.
- Weighted price reads require all selected keys and reject GraphQL errors.
  Categories, prices, units and selected granularity may be explicitly null.
  An empty item list is valid. A missing or null list fails validation.

| Additional provider field | Attribute | Meaning |
| --- | --- | --- |
| `averageAllInPrice` | `average_all_in_price` | Nullable finite price on the category and its items |
| `granularity` | `granularity` | Original nullable string on price and usage items |
| `costsTotalProvisional` | `costs_total_provisional` | Original nullable scalar on the usage category |
| `costsProvisional` | `costs_provisional` | Original nullable scalar on a usage item |

Provisional values are passed through as JSON scalars. Both fields were
booleans in the Dutch samples below. Their precise meaning and possible
values for other contracts remain unverified. Avoid adding them to costs
or coercing them to another type. Failed usage requests keep their
`FrankEnergieException` wrapper with the underlying cause. Cancellation
propagates on both methods.

### Request evidence

Static inspection on 2026-12-21 of Frank Energie Android **4.38.0 (318)**
found the year format on the Insights screen. The detailed SDK selections
match `WeightedAveragePrices` and `PeriodUsageAndCosts` in that build.
Both declare `$date: String!` and `$siteReference: String!`. The screen
enables annual weighted prices for dynamic contracts. Its variable-contract
view enables weighted prices only for a month. The app's 12 chart positions
do not establish a guaranteed item count.

Two independent GraphQL runs on 2026-12-22 used the SDK selections for
Dutch dynamic contracts. Both annual operations agreed on local start
months in `Europe/Amsterdam`.

| Year | Annual prices and usage (`P1M`) | Monthly price control (`P1D`) |
| --- | --- | --- |
| 2025 | All 12 electricity import months. Gas and feed-in were null. | 31 January items for import |
| 2026 | November and December for import and feed-in. Gas was null. | 30 November items for each flow |

Populated categories and items reported `KWH` and numeric all-in prices.
The shared fields matched between basic and detailed annual usage and
monthly price reads. A returned month can still be incomplete. The cause
of absent months, populated gas results and support for other contracts
remain open under [#332](https://github.com/HiDiHo01/python-frank-energie/issues/332).
SDK tests use synthetic responses.

## Result models

The models are exported from the package root as
`WeightedAveragePrices`, `WeightedAveragePriceCategory` and
`WeightedAveragePriceItem`; they are defined in
`python_frank_energie/weighted_average_prices.py`.

| GraphQL field | Python model attribute |
| --- | --- |
| `weightedAveragePrices._id` | `WeightedAveragePrices._id` |
| `gas` | `WeightedAveragePrices.gas` |
| `electricity` | `WeightedAveragePrices.electricity` |
| `feedIn` | `WeightedAveragePrices.feed_in` |
| `averageMarketPrice` | `average_market_price` |
| `averageMarketPricePlus` | `average_market_price_plus` |
| `perUnit` | `per_unit` |
| `items` | `list[WeightedAveragePriceItem]` |
| `items[]._id` | `WeightedAveragePriceItem._id` |
| `items[].date` | `WeightedAveragePriceItem.date` |
| `items[].from` / `items[].till` | `from_time` / `till_time` |

Category values may be explicitly `null`, represented by `None`.
Selected numeric values and units also preserve explicit `null`, rather
than silently becoming zero or an empty string. A missing selected key,
invalid container or non-finite numeric value raises `RequestException`.
An explicitly returned `items: []` is preserved. Time fields remain the
original provider strings; the library does not guess their time zone.

## Provider verification and scope

The **GraphQL selection and variable shape** came from a user-supplied
request with operation name `WeightedAveragePrices`. A read-only live
response for **March 2025**, provided on 2026-11-11, confirmed:

- A nonempty period `_id` containing a site reference and month. The real
  reference and item identifiers are deliberately omitted here.
- `gas: null` and `feedIn: null`, while `electricity` contained the
  monthly `averageMarketPrice`, `averageMarketPricePlus`, `perUnit: "KWH"`,
  and `items` with **31 daily records**.
- Each item contained `_id`, calendar `date`, UTC `from` and `till`
  strings, both numeric price fields, and `perUnit: "KWH"`.
- The **2025-03-30** entry covered **23 hours**: from
  `2025-03-29T23:00:00.000Z` to `2025-03-30T22:00:00.000Z` because
  Europe/Amsterdam entered daylight-saving time. Daily `from`/`till`
  values must not be assumed to span exactly 24 hours.
- A daily `averageMarketPrice` was negative while the corresponding
  `averageMarketPricePlus` was positive. Preserve each value rather than
  clamping negative prices.

These observations confirm the **populated electricity result structure**
and explicitly null gas/feed-in for one site/month. They **do not** establish
the behavior of populated gas/feed-in categories, null numeric fields,
absence of a category, or whether `averageMarketPricePlus` includes
specific taxes/charges. The regression test recreates the observed
31-day/DST shape with **entirely synthetic IDs and prices**, not a copy
of the user's raw response.

In particular, `averageMarketPricePlus` should not be described as
including any specific taxes or markups without provider evidence.
These are weighted-price fields as named by the provider, not synonyms
for the `averageElectricityPrices` fields of `MarketPrices`.
The API surface is additive; no existing pricing operation is changed.
