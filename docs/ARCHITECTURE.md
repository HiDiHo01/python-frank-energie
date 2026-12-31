# Architecture and public API compatibility

This reference records the behavior of `python-frank-energie` after the
[`user_sites()` alias in PR #240](https://github.com/HiDiHo01/python-frank-energie/pull/240).
The [refactoring sequence](#proposed-refactoring-sequence) describes future work
tracked in [issue #177](https://github.com/HiDiHo01/python-frank-energie/issues/177).

## Current implementation

### Components and responsibilities

| Component | Responsibility and dependencies |
| --- | --- |
| [`FrankEnergie`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/frank_energie.py) | The async client façade defines GraphQL operations, validates method arguments, owns authentication and session state, and coordinates the request lifecycle. It also owns operation-specific response recovery and passes responses to model parsers. |
| `FrankEnergieQuery` in [`frank_energie.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/frank_energie.py) | Holds the GraphQL document, operation name, and variables. The constructor accepts a `dict` or `None` for variables and raises `TypeError` for other values. `to_dict()` returns a `dict[str, Any]` with `query`, `operationName`, and `variables`. A supplied variables dictionary is shared with the returned payload. |
| `Authentication` in [`models.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/models.py) | Represents the client's current credentials and expiry metadata. The client constructs it from supplied tokens or parses the result of a login or renewal mutation. The separate [`authentication.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/authentication.py) model is the package export. |
| [`_graphql_transport.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/_graphql_transport.py) | The stateless transport assembles protocol headers, posts JSON using the session supplied by the client, and maps HTTP and shared GraphQL failures. It preserves the operation's redaction policy and parses retry hints when an error indicates rate limiting. Exception types live in [`exceptions.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/exceptions.py). |
| [`models.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/models.py) and [`domain.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/domain.py) | `models.py` is the public import surface for response models. It contains domain models and re-exports the Enode family from [`_enode_models.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/_enode_models.py). [`_model_support.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/_model_support.py) owns shared conversions and dictionary-style access. `domain.py` provides enums, and [`time_periods.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/time_periods.py) supplies price-period helpers. |
| [`_insights.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/_insights.py) | Builds the default and detailed Insights documents and validates provider metadata without deriving costs or intervals. |
| [`weighted_average_prices.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/weighted_average_prices.py) | Provides isolated, typed GraphQL response models and validation for the additive weighted-average-price operation. Values and timestamps are not recalculated; malformed or missing selected data raises `RequestException`. |
| HTTP session and credentials in [`frank_energie.py`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/frank_energie.py) | The client borrows an injected `aiohttp.ClientSession` or lazily creates one. Login, renewal, logout, and local validation coordinate credential changes with a per-client lock. `renew_token()` sends the renewal mutation through the same transport. |

### Runtime state and ownership

The following state is initialized by `FrankEnergie.__init__()`.

| State | Lifecycle and source of truth |
| --- | --- |
| `self._auth` | The authoritative credential object for this client. It starts as `None` unless either constructor token is truthy, in which case the missing token is represented by an empty string. Successful `login()` and `renew_token()` replace it. A rejected refresh token (`RefreshTokenInvalidException` raised by the renewal request) or a successful `logout()` clears it. Rate-limited renewal leaves it intact. Header construction, renewal variables, and the client expiry properties read from it. |
| `self.access_token`, `self.refresh_token` | Legacy writable attributes initialized to `None`. The constructor arguments `auth_token` and `refresh_token` populate `_auth`, which is the source for `get_tokens()`. Writing a legacy attribute has no effect on a request or credential transition. |
| `self._session` | The active HTTP session reference, initially the injected session or `None`. `_ensure_session()` creates a session only when the reference is `None` and marks it as client-owned through `_close_session`. `close()` closes and clears a client-owned session and leaves an injected session open for its owner. A later request can create a new internal session. |
| `self._renew_lock`, `self._credential_owner` | The per-client lock covers credential-changing requests and their local updates. Header preparation and local validation recheck state under the lock before automatic renewal. The recorded owning task can renew during its own login or logout preflight. |

Price and site context come from the arguments and returned models.
`_last_query` and `_last_variables` retain
the last request and its variables until a later `_query()` replaces them or
the client instance is discarded. After `login()`, these references can retain
the login password; `close()` does not clear them. The transport logs variable
names, not values, but retained request state must not be shared in diagnostics
or logs. `get_diagnostic_data()` currently returns a fixed string. The client
holds credentials in memory.

### Request lifecycle and error handling

1. A public operation builds `FrankEnergieQuery`. The shared `_query()` checks
   that the query has a callable `to_dict()` and a nonempty operation name.
2. Header preparation renews the token when `_auth.is_expired` applies. It
   adds the current bearer token when `_auth` is present. `RenewToken` skips
   both the expiry precheck and automatic bearer header. Caller-supplied
   headers are applied last. See the
   [authentication guide](authentication.md#current-authentication-lifecycle).
3. The transport posts JSON to `FrankEnergie.DATA_URL` with an `aiohttp`
   `ClientTimeout(total=30)`. It checks HTTP status before decoding JSON.
   It releases the response before the client classifies the GraphQL body.
   The transport propagates cancellation. Rate limiting supplies a retry hint
   for caller scheduling without sleeping or replaying the request.
4. The client walks GraphQL errors in response order and delegates shared
   error classification to the transport. Operation-specific recovery and
   model parsing remain on the client side of that boundary.
   `me()` can keep usable account data if all errors belong to the optional
   `userSmartHvac` field and no recognized failure takes precedence.
   `month_summary()` handles the known missing-meter-reading response as
   `None`. Smart HVAC query operations enforce stricter response validation
   and redact relevant errors at transport and parsing boundaries. This does
   not cover every Smart HVAC mutation: `smart_hvac_update_settings()` can log
   device identifiers and raw failed responses. Such mutation logs are not
   guaranteed sanitized and require review before sharing.

The following mappings apply at the shared request boundary. Individual public
wrappers can preserve, translate, or handle these errors as described below.

| Failure | Shared request result |
| --- | --- |
| HTTP 401, 403, 400 | `AuthRequiredException`, `AuthException`, `RequestException`, respectively. |
| HTTP 500 and other unmapped HTTP response errors, including `ContentTypeError` for a successful non-JSON response | `FrankEnergieException`. |
| Client timeout, non-response `aiohttp.ClientError` (excluding `ClientResponseError`), or the recognized GraphQL backend timeout | `NetworkError`. |
| HTTP 429 or the recognized GraphQL `Too Many Requests` message | `RateLimitException` (a `RequestException`) with `operation_name` and optional `retry_after` seconds. See [rate-limit errors](rate-limits.md). |
| Known GraphQL authentication or feature errors | Typed exceptions such as `AuthException`, `AuthRequiredException`, `RefreshTokenInvalidException`, `SmartTradingNotEnabledException`, `SmartChargingNotEnabledException`, and `SmartBatteryNotFoundException`. `RefreshTokenInvalidException` subclasses `AuthException`. |
| Other GraphQL errors or malformed responses | Handling depends on the operation. Some errors reach the model parser, which may raise `RequestException` or apply a model-specific fallback. The dedicated [Smart HVAC operations](smart-hvac.md#error-and-privacy-guarantees) reject malformed responses. |

See the request-boundary tests for [timeouts and cancellation](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_graphql_timeouts.py),
[rate limits](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_rate_limits.py), and [partial account responses](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_me_partial_errors.py).

### Public compatibility surface

#### Import paths

| Import path | Current surface |
| --- | --- |
| [`python_frank_energie`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/__init__.py) | `FrankEnergie`, `Authentication`, `CountryCode`, `EnergyType`, `Resolution`, `ContractPriceResolutionChangeResult`, `ContractPriceResolutionState`, `Invoices`, `MarketPrices`, `PeriodUsageAndCosts`, `WeightedAveragePrices`, `WeightedAveragePriceCategory`, `WeightedAveragePriceItem`, `Price`, `PriceData`, `SmartHvac`, `SmartHvacConnectRequest`, `SmartHvacDevice`, `SmartHvacSummary`, `AuthException`, `ConnectionException`, `RateLimitException`, and `RequestException` are in `__all__`. The module also exposes `__version__`. |
| [`python_frank_energie.frank_energie`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/frank_energie.py) | The same `FrankEnergie` class and the directly importable `FrankEnergieQuery` and `sanitize_query()`. The latter masks a password through the shared variables dictionary. `_query()` is private. |
| [`python_frank_energie.authentication`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/authentication.py) | The package-exported `Authentication` class and the separate `AuthenticationResult` dataclass with `authToken` and `refreshToken` fields. |
| [`python_frank_energie.models`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/models.py) | The operation result models, including `UserSites`, `DeliverySite`, `Me`, `User`, and the distinct runtime `Authentication` class. Models such as `PriceData` re-exported by the package root refer to the same classes as their definitions here. |
| [`python_frank_energie.exceptions`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/exceptions.py) | The root-exported exceptions and additional types such as `FrankEnergieException`, `AuthRequiredException`, `RefreshTokenInvalidException`, `NetworkError`, and `NoMarketPricesAvailableException`. `ConnectionException` and `NetworkError` are distinct classes. |
| [`python_frank_energie.domain`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/domain.py) and [`python_frank_energie.types`](https://github.com/HiDiHo01/python-frank-energie/blob/main/python_frank_energie/types.py) | `CountryCode`, `EnergyType`, and the root-exported `Resolution` are domain enums. `models.Resolution` is a separate enum used by the contract-resolution mutation with the same two values, `PT15M` and `PT60M`. `types.PriceResolution` and `types.CountryCode` are literal type aliases. |

#### Client lifecycle and properties

- `FrankEnergie(clientsession=None, auth_token=None, refresh_token=None, version=None)`
  constructs the client synchronously. `async with` returns the same client and
  calls `await close()` on exit without suppressing exceptions. `close()`
  returns `None` and follows the [session ownership rules](#runtime-state-and-ownership).
- `is_authenticated` is a `bool` property that checks for a nonempty access
  token in `_auth`. `validate_authentication()` is async and returns `bool`.
  It checks credential presence under the per-client credential lock, renews
  when needed, and rechecks local state before returning. Absent authentication
  or caught `AuthException`/`AuthRequiredException` produces `False`. Request
  failures such as `RateLimitException` and `NetworkError` can propagate.
- `auth` is a deprecated property that logs a message and returns the current
  `models.Authentication | None`. `token_expires_at` and
  `refresh_token_expires_at` are read-only `datetime | None` properties.
- `get_tokens()` returns the current `(access_token, refresh_token)` pair or
  `None`. It reads both values from one credential object without I/O.
- `login(username, password)` is annotated `models.Authentication | None`.
  Success returns the installed runtime object. Missing credentials raise
  `ValueError`, authentication failures raise `AuthException`, and
  `NetworkError` and `RateLimitException` are propagated.
  `renew_token()` returns the new `models.Authentication`. It raises
  `AuthRequiredException` when `_auth` is absent and propagates renewal errors,
  including `RefreshTokenInvalidException` and `RateLimitException`.
- `logout(installation_id)` returns `bool` and raises `AuthRequiredException`
  when the local authentication check fails. It returns `False` for caught
  request failures or an unsuccessful response. Success clears `_auth`.
- `generate_system_user_agent()` (static) and `get_diagnostic_data()` are
  synchronous and return `str`.

#### Operation methods and return types

All operations in this table are async. Most result models come from `models.py`; the weighted-average-price models come from `weighted_average_prices.py`.

| Area | Method | Annotated return type |
| --- | --- | --- |
| Sites | `UserSites(site_reference=None)`, `user_sites(site_reference=None)` | `UserSites` |
| Account | `me(site_reference=None)`, `old_me(site_reference)`, `user_country()` | `Me` |
| Account | `user(site_reference=None)` | `User` |
| Public prices | `prices(start_date=None, resolution="PT15M")`, `country_prices(country, start_date=None, end_date=None, resolution="PT15M")`, `be_prices(start_date=None, end_date=None, resolution="PT15M")`, `fr_prices(start_date=None, end_date=None, resolution="PT15M")` | `MarketPrices` |
| Customer prices | `user_prices(site_reference, user_country, start_date, end_date=None, resolution="PT15M")` | `MarketPrices` |
| Readings and billing | `month_summary(site_reference)` | `MonthSummary \| None` |
| Readings and billing | `month_insights(site_reference, date)` | `MonthInsights \| None` |
| Readings and billing | `invoices(site_reference)` | `Invoices` |
| Readings and billing | `period_usage_and_costs(site_reference, start_date, *, include_details=False)` | `PeriodUsageAndCosts` |
| Customer prices | `weighted_average_prices(site_reference, month, *, include_details=False)` | `WeightedAveragePrices` |
| Customer prices | `weighted_average_prices_for_year(site_reference, year)` | `WeightedAveragePrices` |
| Contract resolution | `contract_price_resolution_state(connection_id=None)` | `ContractPriceResolutionState \| None` |
| Contract resolution | `contract_price_resolution_request_change(connection_id=None, resolution=None)` | `ContractPriceResolutionChangeResult \| None` |
| Enode | `enode_chargers(site_reference, start_date)` | `EnodeChargers` |
| Enode | `enode_vehicles()` | `EnodeVehicles` |
| Smart Battery | `smart_batteries(*, site_reference=None)` | `SmartBatteries` |
| Smart Battery | `smart_battery_supported_brands()` | `list[SmartBatterySupportedBrand] \| None` |
| Smart Battery | `smart_battery_details(device_id)` | `SmartBatteryDetails \| None` |
| Smart Battery | `smart_battery_settings(device_id)` | `SmartBatteryAdjustableSettings \| None` |
| Smart Battery | `smart_battery_sessions(device_id, start_date, end_date)` | `SmartBatterySessions \| None` |
| Smart Battery | `smart_battery_sessions_enhanced(device_id, start_date, end_date)` | `SmartBatteryEnhancedSessions \| None` |
| Smart Battery | `smart_battery_session_details(device_id, session_date)` | `SmartBatterySessionDetails \| None` |
| Smart HVAC | `smart_hvac_status(site_reference)` | `SmartHvac \| None` |
| Smart HVAC | `smart_hvacs(site_reference)` | `list[SmartHvacDevice]` |
| Smart HVAC | `smart_hvac(device_id)` | `SmartHvacDevice \| None` |
| Smart HVAC | `smart_hvac_summary(device_id)` | `SmartHvacSummary \| None` |
| Smart HVAC | `smart_hvac_connect_requests()` | `list[SmartHvacConnectRequest]` |
| Smart PV | `smart_pv_systems(*, site_reference=None)` | `SmartPvSystems \| None` |
| Smart PV | `smart_pv_system_summary(device_id)` | `SmartPvSystemSummary \| None` |
| Smart Feed-In | `smart_feed_in_sessions(device_id, start_date, end_date)` | `SmartFeedInPeriod \| None` |
| Smart Feed-In | `smart_feed_in_session_details(device_id, selected_date)` | `SmartFeedInDay \| None` |
| Smart feed-in | `user_smart_feed_in(*, site_reference=None)` | `UserSmartFeedInStatus \| None` |
| Smart Trading | `user_smart_trading(*, site_reference)` | `UserSmartTradingStatus \| None` |
| Smart charging | `user_smart_charging(*, site_reference=None)` | `dict[str, object] \| None` |
| App metadata | `app_version()`, `app_notice()` | `dict[str, object] \| None` |
| Rewards | `user_rewards_data()` | `dict[str, dict[str, object] \| None]` |
| Certificates | `tree_certificates()` | `list[dict[str, object]] \| None` |
| Controls | `disable_smart_trading()`, `disable_smart_feed_in()`, `disable_smart_hvac()`, `enode_enable_smart_charging()`, `enode_disable_smart_charging()` | `bool` |
| Settings | `update_user_settings(input_data)`, `enode_update_vehicle_charge_settings(input_data)`, `enode_update_charger_charge_settings(input_data)`, `enode_update_all_vehicle_charge_settings(input_data)`, `smart_hvac_update_settings(device_id, settings)`, `smart_battery_update_settings(device_id, settings)` | `bool` |

### Enode power delivery fault status

A sanitized Home Assistant runtime warning on 2026-12-05 showed that the
Frank Energie Enode charge-state parser received `PLUGGED_IN:FAULT`
([issue #306](https://github.com/HiDiHo01/python-frank-energie/issues/306)).
The SDK recognizes this value as `PowerDeliveryState.PLUGGED_IN_FAULT`
and preserves its original string representation, rather than returning
`UNKNOWN` and logging an unknown-value warning. The existing
`ChargeState.from_dict()` conversion and case-insensitive enum lookup are
unchanged. Missing, null, empty and genuinely unrecognized statuses retain
the existing fallback.

The observation establishes the literal status, not its underlying fault
cause, the affected charger or vehicle operation, or an exhaustive provider
status schema. The SDK does not derive `isCharging` or `isPluggedIn` from
the new enum value. Consumers exposing enumerated sensor states must
include the new option in their allowed values and translations.

### Optional MonthSummary source period

The `MonthSummary.period: str | None` property provides a **validated,
read-only hint** extracted from the existing opaque `_id`. Only the exact
source-ID suffix `|YYYY-MM` is accepted, provided the full identifier has a
single nonempty opaque prefix and a valid four-digit calendar year/month.
For example, `synthetic-site|2026-11` returns `"2026-11"`.

A year-only suffix such as `synthetic-site|2026` returns `None`, as do
invalid calendar years/months, extra separators, trailing characters,
embedded whitespace and unsupported legacy IDs (`summary_123`). The parser
does not expose the private prefix of the source ID, modify the dataclass
fields or constructor, alter the GraphQL query, or create additional API
requests. The supported `MonthSummary.from_dict()` parser returns the
unchanged `MonthSummary` model, including `_id`. The redundant
`old_from_dict()` parser was removed intentionally; external callers must
use `MonthSummary.from_dict()`.

### Smart battery summary status fields

`SmartBatterySummary` exposes four status fields, and they mean different
things:

| Field | Source | Type | Missing, null or empty |
|---|---|---|---|
| `last_known_status` | `lastKnownStatus` | `SmartBatteryStatus` | `UNKNOWN` |
| `activity_status` | `activityStatus` | `SmartBatteryActivityStatus \| None` | `None` |
| `connection_status` | `status` | `SmartBatteryConnectionStatus \| None` | `None` |
| `grid_congestion_status` | `gridCongestionStatus` | `SmartBatteryGridCongestionStatus \| None` | `None` |

`last_known_status` is the steering plan. `activity_status` is what the battery
is doing now, so the two can disagree for a while. The three optional fields
keep "the API sent nothing" (`None`) apart from "the API sent a value this
library does not know" (`UNKNOWN`). They are requested by
`smart_battery_details()`; a field the server rejects fails that call like any
other request error.

Parsing never raises for these fields, and it never logs an arbitrary upstream
string. A known value, matched case-insensitively, returns its member. An
unknown value is logged once, verbatim, only when every word of it belongs to
the battery-status vocabulary; anything else (an identifier-shaped string, free
text, a value of the wrong type) becomes `UNKNOWN` and only a redacted category
is logged, once per enum.

Observed values are limited to the following provider evidence:

- Activity: `CHARGING`, `DISCHARGING` and `STANDBY` (HYXI author report),
  plus `CHARGING` on two Sessy batteries.
- Connection: `CONNECTED` (HYXI and two Sessy batteries) and
  `NO_RECENT_DATA` (one HYXI observation), plus `OFFLINE` (a sanitized
  SDK runtime diagnostic on 2026-12-16; battery provider not identified,
  [issue #322](https://github.com/HiDiHo01/python-frank-energie/issues/322)).
  `OFFLINE` is distinct from `NO_RECENT_DATA`; its precise semantics and
  transitions are not established.
- Grid congestion: `NOT_ENROLLED` (HYXI author report) and `ENROLLED`
  (two Sessy batteries in an independent, read-only diagnostic on
  2026-11-24). `ACTIVE` remains inferred from the Frank Energie app's
  translation keys and is not verified.

The combined Sessy observation had `activityStatus=CHARGING`,
`status=CONNECTED`, `gridCongestionStatus=ENROLLED` and
`lastKnownStatus=null`. The SDK maps the absent steering plan to
`SmartBatteryStatus.UNKNOWN` while retaining the three other fields
independently. A synthetic regression test locks this separation.

This is a small set of observations, not a provider-wide compatibility
guarantee or a complete enum contract. Anker acceptance, offline/unreachable
semantics and transitions, and additional values remain unverified. The API does not allow
schema introspection, so complete value lists cannot be queried; verify new
values only with sanitised observations from an authorised account.

A field rejected by GraphQL is not recovered by a compatibility
fallback; the details method follows its existing request-failure contract.
No provider-specific rejection has been observed. Do not add a fallback
query or retry until a real rejection and the affected provider contract are
established. Any fallback would need to preserve typed authentication,
rate-limit, network and cancellation behavior.

### Migrating from the removed MonthSummary parser

`from_dict()` is **not** a drop-in replacement for malformed or incomplete
responses. The removed parser accepted `old_from_dict({})` and returned
`None`; `MonthSummary.from_dict({})` instead raises
`RequestException("Missing data payload")`. Passing `None`, or a valid
GraphQL envelope containing no `monthSummary` (`{"data": {}}` or
`{"data": {"monthSummary": null}}`), still returns `None`.

The old parser silently supplied default values for some populated summaries.
The supported parser validates these response fields instead:

| API field | Former default in `old_from_dict()` | Requirement in `from_dict()` |
| --- | --- | --- |
| `_id` | `""` | String |
| `expectedCostsUntilLastMeterReadingDate` | `0.0` | Numeric value |
| `meterReadingDayCompleteness` | `0.0` | Numeric value |
| `gasExcluded` | `False` | Boolean |
| `__typename` | `""` | String |

Update external callers to supply the complete, validated GraphQL response
envelope and handle `RequestException` for malformed or incomplete populated
summaries. Do not fabricate missing monetary values or completeness metadata
just to suppress validation errors. The `FrankEnergie.month_summary()`
method already uses the supported parser; the Home Assistant integration has
no known direct calls to the removed method. This intentional breaking
change requires downstream review if an external consumer called
`MonthSummary.old_from_dict()` directly.

**Evidence limit:** The source-ID suffix shape is based on provider
observations, not an independently documented long-term API contract. A
validated month suffix does not prove complete billing coverage. Consumers
must tolerate `None` and must not substitute the current month or
`lastMeterReadingDate`. The latter can lag the API request, and
`meterReadingDayCompleteness == 1` establishes only that the most recent
meter-reading day is complete, not the entire month. Fetch timestamps
and caching belong to the consuming integration.

Public operations apply their own validation, response parsing, and failure behavior.

- Public price methods can run without credentials. `country_prices()` uses
  the `x-country` header and is called by `be_prices()` and `fr_prices()`.
  `country_prices()` retains `end_date` in its signature while sending only
  the start date and resolution as variables. `user_prices()` requires
  authentication and sends the start date and site reference. Its country
  argument is used for parsing. The price parsers can raise
  `NoMarketPricesAvailableException`, a subclass of `RequestException`.
- Most authenticated methods check `is_authenticated` before making a request.
  `UserSites()`, `old_me()`, and the contract-resolution methods check for an
  `_auth` object. `me()` and `user()` require a nonblank site reference in
  practice, even with their `None` defaults. Validation exceptions differ by
  operation. For example, `invoices()` rejects a blank reference with
  `ValueError`, while `enode_chargers()` uses `FrankEnergieException`.
- [Annual Insights](weighted-average-prices.md#annual-insights) uses one
  request per operation, site and calendar year. Detailed usage and price
  responses require the selected fields, including nullable keys. The SDK
  preserves the original units, time strings and provider totals.
- `smart_batteries`, `smart_pv_systems`, `user_smart_charging` and
  `user_smart_feed_in` accept a keyword-only `site_reference`. Omission or
  `None` preserves the account query. A supplied nonblank string goes into
  the variables unchanged. `enode_chargers` binds its existing required site
  and retains `start_date` solely for caller compatibility. `enode_vehicles`
  remains account-wide. A failed site read never falls back to all sites.
- On 2026-12-21, static inspection of Frank Energie Android 4.38.0 (318)
  confirmed `$siteReference: String!` and `siteReference: $siteReference`
  on `smartBatteries`, `smartPvSystems`, `enodeChargers`, `userSmartCharging`
  and `userSmartFeedIn`. The SDK retains its own response fields. Tests cover
  list inventories, nullable enrollments and malformed roots. Dutch
  single-site checks on 2026-12-22 exercised all five reads. Availability
  varied by service. Multi-site isolation remains unverified under
  [#332](https://github.com/HiDiHo01/python-frank-energie/issues/332).
- [Smart Feed-In enrollment](smart-pv.md#smart-feed-in-enrollment)
  keeps a status object when `userCreatedAt` and `userId` are null.
  The model exposes `user_created_at: datetime | None` and
  `user_id: str | None` in the same constructor positions. Only an
  explicit null root on a successful read yields `None`. Consumers
  should read `is_activated` independently of the two metadata fields.
- [Smart Trading enrollment](extra-read-only-queries.md#smart-trading-enrollment)
  requires a nonblank site reference. The package exports `UserSmartTradingStatus`
  from `models.py`. A null creation time preserves all five flags. Only an
  explicit null root on a successful read yields `None`. The client does
  not update its legacy `is_smart_trading` attribute or infer battery activity.
- Enode, Smart Battery, and Smart HVAC **inventory** methods distinguish a
  successful empty inventory from an invalid or failed response. They
  preserve typed request failures. Smart HVAC detail, summary, and feature
  status can return `None` for an explicit null field.
- `month_summary()` can also return `None` for valid no-data payloads. It
  propagates authentication, network, and rate-limit exceptions and rewraps
  other caught failures in `FrankEnergieException`.
- `period_usage_and_costs()` rewraps request failures in `FrankEnergieException`.
  The default read retains usable partial data with unclassified GraphQL
  errors after transport classification. Detailed reads reject any GraphQL
  error. Both reject malformed error entries and preserve cancellation.
  `month_insights()` preserves typed authentication, network, rate-limit and
  parsing errors; it recognizes one narrowly verified missing-reading error
  as a normal unavailable (`None`) result. The contract-resolution methods return `None` on
  caught request or parsing failures. The boolean controls and settings
  methods return `False` on caught request failures. On success, some check a
  provider result field and others accept a nonempty response without errors.
  Authentication and input checks before these handlers still raise.
  Cancellation propagates.
- `smart_battery_details()` can return `None` on request or parsing failures.
  `smart_battery_settings()` returns `None` on a not-found error or unusable
  settings data while other request errors propagate.
  `smart_battery_sessions()` propagates `RateLimitException` unchanged and
  returns `None` for a not-found error or other caught request failures.
  Its model parsing occurs after the request exception handler.
  The query requests the case-sensitive `fairUsePolicyVerified` field.
  `SmartBatterySessions.fair_use_policy_verified` preserves explicit booleans;
  missing, null, and non-boolean values return `None` (unknown). For backwards
  compatibility the legacy `fairusePolicyVerified` response spelling is accepted
  only when the canonical key is absent. The existing boolean
  `fairuse_policy_verified` is true only for verified true and otherwise false;
  callers needing an unknown state should use the optional attribute. Existing
  positional constructors remain valid; direct construction defaults the new
  field to unknown. This is a parsing fix, not evidence of the provider's
  fair-use rules, eligibility, or compliance semantics.

#### Smart Battery period and day evidence (SDK #337)

The Android 4.38.0 build 318 bundle references the period
`SmartBatterySessions` and day-detail `SmartBatterySession` documents.
On 27 December 2026 a maintainer-authorized observation of one eligible
Frank Energie account/device confirmed both populated selections and matching
device/calendar identities. The maintainer confirmed energy volumes in kWh,
`ALL_IN` interval prices in EUR/kWh, and monetary values in EUR. The
`startCharge` and `endCharge` unit is still unspecified; preserve numeric
values without assuming percentages or battery capacity. Provider/product
coverage and measurement/settlement semantics beyond this observation remain
unverified.

The independent, opt-in enhanced methods do not change the default method's
arguments or return model. The default `smart_battery_sessions()` selection
no longer requests `periodFrankSlim`: on 31 December 2026 a contributor
reported that this field caused the entire query to be rejected in an
authorized single-account check (PR #365). The Android selection uses
`periodBreakdownFrankSlim`, which remains requested and is parsed separately.
For new responses omitting `periodFrankSlim`, `period_frank_slim` is `None`;
use `period_breakdown_frank_slim` instead. Historical responses that include
the old field remain parseable; the SDK does not copy the breakdown into it.
The enhanced selection is unchanged:

```python
from datetime import date

period = await client.smart_battery_sessions_enhanced(device_id, date(2025, 1, 10), date(2025, 1, 12))
detail = await client.smart_battery_session_details(device_id, date(2025, 1, 10))
```

The methods each send one scoped selection through the existing authenticated
transport (token renewal may occur). There is no fallback to another selection,
device or site and no background day-by-day polling. Call only for a provider
capability verified by the consuming application. The original positional
constructors, model serialization and import paths remain valid; the enhanced
period model is separate and deliberately does not pretend the unselected
legacy trading/imbalance fields were returned.

The new public dataclasses preserve real zero, signed values, explicit null
(including lists and flags), and unknown status separately. Missing selected
fields, invalid/non-finite values, mismatched device/dates, overlapping or
out-of-session intervals, null roots and error-bearing result envelopes are
rejected as `RequestException` rather than interpreted as empty activity. A recognized
missing-battery response returns `None`; authorization, rate-limit/retry
metadata, network failures and cancellation otherwise propagate. The parser
preserves provider calendar dates and explicitly offset timestamps, including
23/25-hour DST days; it does not invent missing days, fill holes, calculate
settlement totals, or assume interval resolution or completeness.

The observed signed interval volume convention was positive charge and
negative discharge, agreeing with independent provider totals. Observed
period/day results included the reported trading result, Frank Slim and
congestion compensation; invoice discount also reflected signed EPEX
correction. Do not recalculate a result, add compensation twice or derive
amounts from all-in interval prices. Preserve the independent
`is_provisional` flag even for a `COMPLETE_FINAL` session. A nullable daily
bonus/savings value is distinct from a reported aggregate zero.

The independent [session diagnostic](https://github.com/HiDiHo01/python-frank-energie/blob/main/scripts/diagnose_frank_battery_sessions.py)
summarizes selected response-field shapes and counts, not account identifiers,
timestamps or exact monetary/energy values. It distinguishes missing, null,
invalid, empty, zero, sign and boolean values; numeric signs and boolean
states are still account-derived evidence, so review the report before
sharing it. An observed shape does not establish a unit, accounting formula
or a complete set of interval records.

From the repository root, offline comparison of two locally saved authorized
GraphQL envelopes uses no credentials and performs no network requests. Supply
a single JSON array containing the period and day response envelopes, in that
order, via standard input (maximum combined input: 1 MiB plus 16 bytes).

```bash
python -m scripts.diagnose_frank_battery_sessions --offline \
  --start 2026-12-01 --end 2026-12-02 --day 2026-12-02 < sessions.json
```

Offline identity remains unverified. Only when the account owner authorizes
the reads, use the existing local `.env` credential configuration and
explicitly choose the battery's account-inventory ordinal (not a site
assignment). The sample is restricted to 1–31 calendar days and one day
within that period:

```bash
python -m scripts.diagnose_frank_battery_sessions --live --env-file .env \
  --battery-number 1 --start 2026-12-01 --end 2026-12-02 --day 2026-12-02
```

The live diagnostic authenticates once, reads inventory once, sends at most
one period and one day request, and stops on a request failure or on an
unverified period identity. It uses the two app-evidenced read selections
solely for independent provider verification, with no SDK import,
introspection, device writes or automatic retries. It does not expose
credentials, device IDs or raw responses. The published SDK and Home
Assistant must not select these extra fields until the verified provider
contract and compatible implementation are reviewed. Keep raw captures
local and provide only the sanitized evidence for issue #337.

See the [inventory](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_device_inventories.py),
[control](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_smart_controls_mutations.py), and
[contract-resolution](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_contract_price_resolution_mutations.py) tests.

#### Naming and model access

- Client operations generally use `snake_case`, Python classes use PascalCase,
  and GraphQL operation and field names follow the existing wire format.
  Existing models expose both naming styles where supported. For example,
  `ContractPriceResolutionChangeResult` exposes `effective_date` and
  `effectiveDate`.
- `user_sites(site_reference=None)` delegates to `self.UserSites(site_reference)`
  and returns the same result object or propagates the same exception. The
  legacy operation sends an empty variables dictionary regardless of the
  argument. The parser requires a nonempty site list, fills its top-level
  fields from the first entry, and exposes the parsed entries in
  `deliverySites`. The `address.addressFormatted` selection is a list of
  two or more nonempty strings for each site. Read or write the address lines
  in the first-site summary via `UserSites.address_formatted` (`list[str] | None`).
  Parsing yields `None` when the address is absent, null, too short, or
  malformed. The alias shares its value with the public dataclass field
  `addressFormatted`. Keyword construction, `dataclasses.replace()`, and
  `dataclasses.asdict()` use that original spelling.
  `DeliverySite.address` independently parses each site's first two lines
  into an `Address` object, or `None` for an invalid address; valid
  additional raw lines are retained by the top-level field but are not
  interpreted by the legacy structured-address parser. Each site with a
  non-null `address` that fails validation emits one warning, including
  the first site. The message contains no address lines or site reference.
  An omitted or null `address` yields `None` silently. Neither parser
  stringifies invalid non-string elements. This corrects the formerly
  always-missing top-level attribute and intentionally changes its public
  value from `None` to `list[str]` for valid responses. Other first-entry
  fields describe the returned order; site selection is up to the caller.
  The [alias tests](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_user_sites_alias.py) cover forwarding,
  result identity, and error parity. The
  [address regression tests](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_user_sites_address.py) cover
  parsing and invalid payloads.
- Both site methods declare `UserSites` as their return type. On Python
  3.14, default runtime inspection of that annotation resolves to the
  class-local `FrankEnergie.UserSites` method. The methods still return the
  model. Consumer reliance on evaluated annotations needs investigation
  before changing the signatures or model names.
- `DictLikeMixin` gives selected models, such as `Connection`, `EnodeVehicle`,
  `SmartPvSystem`, and `UserSmartFeedInStatus`, legacy read access via
  `obj[key]`, `obj.get(key, default)`, and `key in obj`. A camelCase key is
  normalized to snake_case first, with the original attribute as a fallback.
  Missing bracket keys raise `KeyError`. `get()` returns the default only
  when the key is missing, so an existing attribute set to `None` still returns
  `None`. The mixin implements just these access operations.
- `MarketPrices.electricity` and `MarketPrices.gas` are `PriceData` objects.
  Model-level helpers, fields, constructors, and parsers are observable to
  callers through their existing imports. Examples of covered behavior include
  price interval helpers, status parsing, and nullable fields in
  [model tests](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_models.py) and [domain tests](https://github.com/HiDiHo01/python-frank-energie/blob/main/tests/test_domain.py).

#### The two authentication models

| | `authentication.Authentication` (package export) | `models.Authentication` (client runtime type) |
| --- | --- | --- |
| Construction | Slotted dataclass with `auth_token`, `refresh_token`, optional `version=None`, and two optional expiry fields. `authToken` and `refreshToken` are read-only aliases. | Dataclass with `authToken`, `refreshToken`, required `version` accepting `None`, and two optional expiry fields. Construction backfills missing expiry metadata from token claims when available. |
| `from_dict()` | Parses tokens from the nested login or renewal payload, leaving version and expiry fields at their defaults. Malformed payloads can raise `AuthException`. | Parses the tokens and response version. An undecodable token is tolerated with unknown expiry. A decodable token with an unusable `exp` claim raises `AuthException`. |
| Expiry helpers | Has `is_expired` and `is_refresh_token_expired` properties plus `auth_token_valid()` and `auth_refresh_token_valid()` for local expiry checks. | Has `is_expired` for the access token. The refresh expiry is stored as metadata and exposed through the client's `refresh_token_expires_at`. |
| Client use | Independently importable as `python_frank_energie.Authentication`. | The class behind `_auth` and the results of `login()`, `renew_token()`, and deprecated `auth` access. |

Both `is_expired` implementations use a five-minute margin for known expiry.
With unknown expiry, they treat a nonempty token with at least three
dot-separated parts as due for renewal. The expiry values are local hints
for when to renew. The provider determines whether a token is accepted.

#### Compatibility review before moving code

Preserve both import paths and constructor shapes for the authentication
models, and account for their distinct runtime types. Preserve existing
client signatures, awaitability, return shapes and identities where exposed,
model field aliases and dictionary-like access, and operation-specific
exception behavior. Removing a legacy method, model path, accessor, or
publicly named attribute requires an explicit migration decision. Consumer
use of the initialization-only token attributes and direct imports of the
older model classes needs further investigation before such a decision.

### Home Assistant boundary

This package is a standalone Python library. It owns request execution,
in-memory credentials, and parsing of Frank Energie data. Home Assistant
owns its `DataUpdateCoordinator`, `ConfigEntry.runtime_data`, credential
persistence, delivery-site selection, entity/device lifecycle, and update
planning. It decides when to poll, whether to retain previously fetched data
after a failed update, and how to schedule a later attempt after throttling.
These application concerns belong in the separate
[Home Assistant integration](https://github.com/HiDiHo01/home-assistant-frank_energie).

There is one existing runtime boundary leak in the library. Importing
`frank_energie.py` on Windows sets the process-wide asyncio event-loop policy.
Moving that responsibility to the application is a separate proposed step.

## Proposed refactoring sequence

Use one independently reviewed PR per step and characterize existing behavior
before moving it. The sequence records proposed boundaries for issue #177.

### 1. Move event-loop policy to the application

- **Current problem.** Importing the client changes the Windows process-wide
  loop policy. The selected policy can affect the consuming application.
- **Proposed contract and risk.** Importing the library leaves runtime policy
  selection to the caller. Windows applications may currently rely on the
  selector policy installed by the import.
- **Regression tests and readiness.** On Windows, compare the policy before
  and after import in a fresh process. Exercise session creation, request
  cancellation, and cleanup on supported Python versions. Verify the actual
  Windows consumer setup before removing the import-time policy change.

### 2. Consolidate authentication ownership

`FrankEnergie` owns its credential lifecycle through `_auth`, using
`models.Authentication` as its canonical credential model. Construction from
persisted tokens, login and renewal use that class. The package-level
`Authentication` export remains the standalone snake_case dataclass.

Both classes share token payload selection and the renewal window policy.
They retain their existing constructors, identities, fields and parser
contracts. The standalone parser leaves version and expiry metadata unset.
The client model validates the version and handles JWT expiry metadata.
These local expiry checks do not establish upstream token acceptance.

Login, direct and automatic renewal, and logout share a lock. Credential
changes take effect in lock acquisition order. Direct renewal still requests
new credentials when scheduled after a different renewal. Automatic renewal
rechecks expiry before sending a request. See the [authentication guide](authentication.md#concurrent-renewal-protection).

### 3. Separate GraphQL transport from domain operations

The transport module borrows the active session for the duration of a request.
The client owns that session reference and decides whether to close it. The
client also owns the renewal lock and passes the authorization header prepared
from current credentials to the transport.

`_query()` coordinates the exchange and response classification in one
exception scope. The transport supplies the shared mappings. The client keeps
operation-specific handling such as partial `Me` results and responses with
missing month readings, then hands the result to the corresponding parser.

### 4. Split domain model modules behind existing imports

Keep the public `models` import path and package exports. Each family
owns its response parsing and nested records. Shared conversions and
`DictLikeMixin` belong in `_model_support.py` so model implementations can
use them without importing the public façade.

| Family | Responsibility |
| --- | --- |
| Enode | Charger and vehicle inventories, charge settings and state, and intervention records. Implemented in `_enode_models.py`. |
| Account and sites | User, delivery site, connection, contract and account overview models, including composition of optional service data. |
| Billing and usage | Invoices, period usage and costs, and month summaries and insights. |
| Prices | Market-price intervals, aggregation and time windows. Weighted average prices already have their own module. |
| Smart services | Separate families for Smart HVAC, Smart Battery, and Smart PV and feed-in. Each owns its device and operation result models. |
| Credentials | The client credential model and standalone authentication contract described above. |

Move one family per change and keep the original class objects available
through the public façade. The Enode classes and shared mixin retain their
original qualified names for pickle compatibility. Test model identity,
constructors, nested serialization, nullable fields, timestamp behavior,
and `DictLikeMixin` key access as each family moves.

### 5. Resolve unused client fields and legacy naming

The SDK has no cached delivery site, country, or resolution. The caller
selects a site from `user_sites()` and supplies the reference to site-scoped
requests. Both `user_sites()` and `UserSites()` accept the legacy optional
argument, and the built-in query fetches all sites. Public market-price
requests send the caller's resolution. Customer `user_prices()` sends the
site and start date, and uses the country for parsing. It accepts the legacy
`end_date` and `resolution` arguments for compatibility. Contract resolution
is provider state scoped by the explicit connection ID.

The Home Assistant integration owns site selection, price resolution and
credential persistence. Its configuration and coordinator use the legacy
`UserSites()` name and persist token values returned by login and renewal.
`get_tokens()` also lets callers persist the current pair after automatic
renewal. The deprecated `auth` property and writable token placeholders
remain available to existing callers.

## MonthInsights provider-backed nullable contract (issue #266)

`FrankEnergie.month_insights(site_reference, date)` requires an authenticated client,
nonempty site reference and a strict ASCII `YYYY-MM` period (year 0001–9999,
month 01–12). Year-only `YYYY` is not supported. A live year-only probe returned
`monthInsights: null` without a reported error, which does not verify yearly
aggregate support.

The read-only `MonthInsights.period` property returns the observed `YYYY-MM`
label from the record's opaque `_id`. For example, `synthetic account|2026-10`
gives `"2026-10"` even when the last reading is dated November 13. The prefix
must contain printable text and can include spaces. Exactly one `|` must
separate it from an ASCII year (0001–9999) and month (01–12). Unsupported
IDs, including year-only labels, yield `None`. The provider may change this
convention. The property uses only the returned ID, independently of the
requested month and reading date. A day completeness of `1.0` describes the
last processed reading day. Full-month billing coverage remains unknown.

In a valid JSON response, provider-supplied `0` remains `0.0`, negative
feed-in costs/usage remain negative, and missing or explicit `null` numeric
fields map to `None`. `gasDifference`, `electricityDifference` and
`feedInDifference` are independently nullable; `gasExcluded=False` does not
imply a non-null gas comparison. Present blocks retain partial null numbers
and `unit=""` distinctly from an absent/null `unit`; malformed non-null
numbers and block types raise sanitized `RequestException` errors.

`lastMeterReadingDate` may be missing/null, or an ISO8601 date/datetime
normalized to UTC; `meterReadingDayCompleteness` and `gasExcluded` remain
optional rather than acquiring fabricated zero/false defaults. The existing
`MonthInsights` and `Difference` field order and constructor arity are retained,
but consumers must now handle `float | None`, `Difference | None`,
`datetime | None` and `bool | None` explicitly. This is a deliberate typing
migration for data fidelity, and consumers such as the Home Assistant
integration must be audited and updated before release.

Both `MonthInsights` and `Difference` expose **writable, typed `snake_case`
property aliases** for their existing camelCase model fields (for example,
`expected_costs_gas`/`expectedCostsGas`, `actual_usage`/`actualUsage`,
and `invoice_id`/`invoiceId`). Both names read and write the same value.
The original camelCase names remain the stored dataclass fields, preserving
existing keyword and positional constructors, `dataclasses.fields()`,
`dataclasses.asdict()`, and `dataclasses.replace()`. The aliases are
properties, not additional serialized fields. Consumers can incrementally
adopt `snake_case` without migrating existing persistence or API call sites.
The SonarQube S116 reports on the legacy fields therefore remain public-API
compatibility exceptions rather than grounds for a breaking rename.

A real `2026-12` query produced `data.monthInsights=null` alongside a single
GraphQL error indicating first/last meter readings were missing, on
`path=["monthInsights"]`. The transport recognizes **only** this observed
error shape (single error, exact path, explicit null payload) as unavailable
and returns `None` without leaking account identifiers. An explicit null
without GraphQL errors is also `None`, but a missing/malformed response,
unknown error or multiple errors remains a sanitized failure. The matching
rule is provider-observation-based, not a guarantee of future API behavior.


#### Removed meter-reading operation

The former `meter_readings(site_reference)` method and its
`ActualAndExpectedMeterReadings` GraphQL operation were removed because the
operation fails GraphQL validation and no verified supported query is available
as a replacement. The associated `EnergyConsumption` and
`DailyConsumption` models were implementation-only and have also been
removed.

This is a breaking API change for consumers importing or calling these
symbols. There is no drop-in replacement: `period_usage_and_costs()` exposes
period usage and cost data, but it does not establish equivalent
actual-versus-expected meter-reading semantics. Consumers must migrate only
if that distinct data contract meets their requirements.
