# Additional read-only GraphQL operations

## Smart Trading enrollment

Use an authenticated client and pass the reference of the selected delivery site.
The SDK sends one `UserSmartTrading` query and never retries it at account level.
This read does not accept terms, activate trading or change battery settings.

```python
from python_frank_energie import FrankEnergie


async def trading_active(client: FrankEnergie, site_reference: str) -> bool | None:
    """Keep an absent status distinct from an inactive enrollment."""
    status = await client.user_smart_trading(site_reference=site_reference)
    return None if status is None else status.is_activated
```

Only a successful `userSmartTrading: null` returns `None`. A complete object
returns `UserSmartTradingStatus`, including when `is_activated` is false.
Read `has_accepted_terms`, `is_app_onboarding_available`,
`is_available_in_country` and `is_available_on_site` independently.
These flags do not describe the current activity of a battery.

The SDK requires five booleans and a `userCreatedAt` key. A null value leaves
`user_created_at` as `None` and preserves all flags. A populated timestamp must
include a timezone offset or `Z` and is converted to UTC. Missing fields,
malformed values and unclassified GraphQL errors raise `RequestException`.
Recognized failures such as `SmartTradingNotEnabledException` propagate.

The request matches Frank Energie Android 4.38.0 (318), inspected on
2026-12-30. Response types, nullability and timestamp format have only been
tested with synthetic data. Live provider verification is pending.

## Smart Battery supported brands

Call the catalogue using an authenticated SDK client:

```python
from python_frank_energie import FrankEnergie, SmartBatterySupportedBrand


async def battery_options(client: FrankEnergie) -> list[SmartBatterySupportedBrand] | None:
    """Discover advertised brand and connection options."""
    return await client.smart_battery_supported_brands()
```

The operation matches the selection in Frank Energie Android 4.38.0 (318):
`SmartBatterySupportedBrands` has no variables and requests only `brand`,
`connectMode` and `provider`. It does not retrieve linked devices,
start a connection, request a login URL or send a mutation.

The SDK conservatively requires authentication and accepts an explicit null
root as `None`, an empty list as `[]`, or a list of typed records with
nonblank strings `brand`, `connect_mode` and `provider`. It preserves
record order and different connection options for the same brand, without
assuming a closed set of allowed values. Missing fields, malformed entries,
null field values and unclassified GraphQL errors raise `RequestException`;
recognized authentication and rate-limit errors and cancellation propagate.

Only the request document is observed in the APK. Authentication necessity,
response shape, field types, nullability and allowed values are not yet
verified against the live provider; the conservative parser behavior above
is tested with synthetic fixtures.

## Historical queries

The following five selections were previously stored as commented GraphQL
examples in `python_frank_energie/frank_energie.py`. They now have typed
asynchronous methods on `FrankEnergie`. All use the existing authenticated
transport. Only `user_smart_charging` accepts an optional argument.
Pass `site_reference=` to bind one site or omit it to keep the account
query. A scoped failure never triggers an account-level retry. The site
argument was observed in Android 4.38.0 (318) on 2026-12-21. The earlier
live responses below cover the account query only.

| Method | operationName | Root selection | Return type |
| --- | --- | --- | --- |
| `user_smart_charging(*, site_reference=None)` | `UserSmartCharging` | `userSmartCharging` | `dict[str, object] \| None` |
| `app_version()` | `AppVersion` | `appVersion` | `dict[str, object] \| None` |
| `user_rewards_data()` | `UserRewardsData` | `me`, `userRewardsData` | `dict[str, dict[str, object] \| None]` |
| `tree_certificates()` | `TreeCertificates` | `treeCertificates` | `list[dict[str, object]] \| None` |
| `app_notice()` | `AppNotice` | `appNotice` | `dict[str, object] \| None` |

## Provider verification status

- **UserSmartCharging:** two sanitized read-only live responses on
  2026-11-11 confirmed both `isActivated: false` (with
  `userCreatedAt: null` and `userId: null`) and `isActivated: true`
  (with an ISO 8601 UTC `userCreatedAt` timestamp string and a nonempty
  opaque `userId`). Both returned `provider: "ENODE"`,
  `isAvailableInCountry: true`, `needsSubscription: false`,
  and `subscription: null`. This verifies the field selection and absence
  of operation arguments for the observed accounts, not universal availability
  or a non-null subscription shape. Tests use a synthetic user ID and timestamp;
  originals are not stored in this repository.
- **AppVersion:** a read-only live response on 2026-11-11 returned
  `{"data": {"appVersion": {"ios": null, "android": null}}}`. This confirms
  the named operation, the root object, and the platform fields for the
  observed account. Both platform objects can be null; null must not be
  interpreted as a validation error or invented version data.
- **UserRewardsData:** two read-only live responses on 2026-11-11 confirmed
  both root objects: `me` with `id` and `UserSettings` (`id` and
  `rewardPayoutPreference: "DISCOUNT"`), and `userRewardsData`.
  The first had `activeConnectionsCount: 1`, `activeFriendsCount: 0`,
  `acceptedRewards: []`, and `upcomingRewards: []`. The second had
  `activeConnectionsCount: 1`, `activeFriendsCount: 1`, one populated
  `acceptedRewards` record and `upcomingRewards: []`. The populated
  reward included numeric awards and connection values, nullable
  `awardedTreesAmount: null`, UTC timestamp strings
  (`availableForAcceptanceOn`, `acceptedOn`), boolean flags
  (`isRewardForOwnSignup`, `hasPossibleSmartChargingBonus`),
  `coolingDownPeriod`, nested `InviteLink`, and
  `AdditionalBonuses: []`. The observed `InviteLink` included
  `id`, `type: "GROUP"`, `fromName`, `templateType: "DEFAULT"`,
  `awardRewardType`, `treesAmountPerConnection`, and
  `discountPerConnection`. Account, invitation and reward IDs,
  referrer names, and original dates are not stored in the repository;
  tests use entirely synthetic values. Nonempty `upcomingRewards`
  and `AdditionalBonuses` have not yet been observed.
- **TreeCertificates:** a read-only live response on 2026-11-11
  returned `{"data": {"treeCertificates": []}}`. This confirms the named
  operation and explicitly empty inventory for the observed account. It
  does not verify the shape of populated certificate records.
- **AppNotice:** a read-only live response on 2026-11-11 confirmed
  `appNotice` as an object with `active: true`, a non-empty `message`,
  and `title: ""` (an explicitly empty string). The actual notice message
  is not recorded in this repository; tests use synthetic text. This confirms
  the observed named operation and selection for one account, not every
  possible future notice state.

## Data and error semantics

A successful response must include `data` as an object and the selected root
fields. **An explicitly returned `null` is retained as `None`**; a missing
root, malformed record, or malformed `errors` container raises
`RequestException`. Only `treeCertificates: []` confirms a successful empty
certificate list. Selected fields must be present, including nullable ones. A non-null
Smart Charging subscription must contain `startDate`, `endDate`, `id`, and
`proposition`; its proposition must contain `product` and `countryCode`.
A null subscription stays valid. Non-null subscription responses have not been
observed from the provider, so these shape checks use synthetic fixtures.
For non-null app-version platforms, `version` must be present and be a string or null.
For non-null reward data, `acceptedRewards` and `upcomingRewards` must be
lists; each reward and its non-null selected nested records must have the
selected keys. `me.UserSettings` must have its selected keys when non-null.
No values are invented or coerced, and the methods do not log raw responses,
user IDs, reward details, or tokens. Malformed JSON envelopes and error
containers are rejected before the shared GraphQL error handler; provider
error details for these operations are suppressed while known authentication,
timeout and rate-limit classifications remain intact.

`user_rewards_data()` returns both root fields so `me: null` is not confused
with `userRewardsData: null`. Rate limits, auth errors, request/network errors
and `asyncio.CancelledError` propagate through the normal transport contract.

## Example

```python
async with FrankEnergie() as client:
    await client.login(username, password)
    status = await client.user_smart_charging()
    certificates = await client.tree_certificates()
```

Provide `username` and `password` securely at runtime; never commit them or
write returned account data into logs. Add live provider fixtures only after
they have been sanitized. Routine regression tests use synthetic values.
