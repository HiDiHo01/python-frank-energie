# Smart PV inventory and GraphQL status

The asynchronous client exposes the read-only `FrankEnergie.smart_pv_systems()` and
`FrankEnergie.smart_pv_system_summary(device_id)` methods.

The [Smart PV field matrix](smart-pv-field-matrix.md) documents all 27 currently
selected fields, their typed model mappings, and the evidence boundary.
A read-only `__typename` check succeeded on 2026-11-11, but `__schema` was
rejected with a GraphQL validation error. This does not establish why
introspection failed or which unqueried fields might exist. Under
[issue #244](https://github.com/HiDiHo01/python-frank-energie/issues/244),
acceptance covers independently verifiable fields, not the complete provider
schema. A provider schema export is not required for issue closure.

## Smart Feed-In enrollment

Pass `site_reference=` to `smart_pv_systems` or `user_smart_feed_in`
to select one site. Omitting it keeps the original query. The Android
4.38.0 (318) request binds the site on both roots.

On 2026-12-22 a site-specific Frank Energie response contained a
`userSmartFeedIn` object with a boolean `isActivated` and explicit nulls
for both `userCreatedAt` and `userId`. The SDK preserves the status and
reads activation directly from `is_activated`. Check `user_created_at` and
`user_id` for `None` before formatting them. The same rules apply to
account and site requests.

| Response | Result of `user_smart_feed_in()` |
| --- | --- |
| Successful response with `userSmartFeedIn: null` | `None` |
| Complete object with nullable user fields | `UserSmartFeedInStatus` with the original flags |
| Missing root, invalid envelope or GraphQL failure | Request error |
| Missing selected field or invalid field value | `ValueError` without raw provider values |

Both metadata keys must be present. A populated identifier must be
nonblank. The SDK keeps the existing UTC interpretation of ISO timestamps
without an offset. It converts timestamps with an explicit offset to UTC
while preserving the instant. Tests also cover mixed null and populated
fields using synthetic examples.

## Inventory: `smart_pv_systems()`

Site-specific checks on 2026-12-22 returned an empty PV list in one run
and an unavailable service in another. A populated site-specific list
and isolation between sites remain unverified under
[#332](https://github.com/HiDiHo01/python-frank-energie/issues/332).

The Smart PV inventory is a `SmartPvSystems` model with a `systems` list.
A verified empty inventory is returned only when the provider successfully
returns an explicitly empty list, without GraphQL errors:

```json
{"data": {"smartPvSystems": []}}
```

A user-supplied, real GraphQL response when **Smart Feed-In is not enabled** is:

```json
{
  "data": null,
  "errors": [
    {
      "message": "user-error:smart-feed-in-not-enabled",
      "path": ["smartPvSystems"]
    }
  ]
}
```

For this exact known response, `smart_pv_systems()` raises
`SmartFeedInNotEnabledException`, a subtype of `RequestException`,
rather than producing a verified empty inventory. The exception does
**not** establish whether physical solar panels exist, or whether
previously registered hardware was disconnected.

Missing, partial, malformed or error-bearing inventories raise
`RequestException` rather than being silently treated as absent.
Returned systems require complete queried records and unique nonblank
string IDs. Nested panel groups also require valid unique IDs.
Malformed non-null panel-group numeric values and dates are rejected rather
than silently interpreted as missing. Valid null optional values and
supported numeric-string representations remain accepted.
A null or non-string `connectionEAN` is invalid; `deletedAt`
may be null but must be a valid date string when present.
A `null` inverter-serial-number list retains its supported
empty-list model representation.

## Summary: `smart_pv_system_summary(device_id)`

A summary independently contains `operational_status`,
`operational_status_timestamp`, `steering_status`,
`total_bonus` and `total_result`. A provider-reported
`operational_status=ON` is not a production measurement;
`steering_status=INACTIVE` does not establish disconnection.
UTC timestamps remain timezone-aware.

## Downstream applications

A consumer must distinguish a successful empty PV inventory from
`SmartFeedInNotEnabledException` and other `RequestException`
results. In particular, Home Assistant's stale-device Repairs
must not count feature-disabled or malformed responses as
verified absence.

Related: [python-frank-energie #243](https://github.com/HiDiHo01/python-frank-energie/issues/243)
and [Home Assistant #455](https://github.com/HiDiHo01/home-assistant-frank_energie/issues/455).

## Session evidence diagnostic (issue #339)

Offline inspection on 27 December 2026 of APK 4.38.0 build 318 (see
[issue #339](https://github.com/HiDiHo01/python-frank-energie/issues/339))
confirmed that the app selects separate generated, estimated generated and
injected volumes in `SmartFeedInSessions` and `SmartFeedInSession`.
Period rows contain result and bonus, not volumes. Daily intervals select
actual/estimated generation and price, **not interval injection**.
The diagnostic originally established only selected fields. Subsequent provider
confirmation supports the explicit SDK reads described below; measurement
source, settlement and provider eligibility remain bounded by the observations.

The independent [diagnostic](https://github.com/HiDiHo01/python-frank-energie/blob/main/scripts/diagnose_frank_feed_in_sessions.py)
reuses the bounded battery diagnostic transport and shape helpers. Offline,
supply a JSON array with the period and day GraphQL envelopes in order:

```bash
python -m scripts.diagnose_frank_feed_in_sessions --offline \
  --start 2026-12-01 --end 2026-12-02 --day 2026-12-02 < sessions.json
```

Only with the account owner's authorization, configure the known site
reference in the local `.env` as `FRANK_ENERGIE_SITE_REFERENCE` and select
the PV inventory ordinal for that site. A valid reference may include spaces;
it must be passed unchanged. An explicit `--site-reference` overrides the
local configuration. The diagnostic reads the selected dotenv once and
validates the site and credentials before login.

```bash
python -m scripts.diagnose_frank_feed_in_sessions --live --env-file .env \
  --pv-number 1 \
  --start 2026-12-01 --end 2026-12-02 --day 2026-12-02
```

No unscoped fallback, introspection or retries; at most four requests.
A mismatching identity or calendar date stops the sequence; timestamp
shapes are not interpreted as validated date boundaries. A day failure
preserves the independent period report. Only shapes, signs and counts
are emitted, not identifiers or measurements. Review before sharing;
keep raw data and the actual site reference local. Confirm units, site
attribution and meaning independently before adding public SDK fields.

## Smart Feed-In period and daily history

After selecting a PV device through the existing site-scoped inventory
(`smart_pv_systems(site_reference=...)`), callers may explicitly request one
inclusive calendar-date range or one day. The session operations bind the
selected opaque device identifier, not a site reference. They do not retrieve
inventory or enrollment implicitly, create polling tasks, retry unscoped, or
modify the device. Check eligibility using existing enrollment/inventory data.

```python
from datetime import date

period = await client.smart_feed_in_sessions(device_id, date(2025, 6, 1), date(2025, 6, 7))
day = await client.smart_feed_in_session_details(device_id, date(2025, 6, 4))
if period is not None:
    print(period.period_generated_volume, period.period_generated_volume_estimate, period.period_injected_volume)
if day is not None:
    print(day.generated_volume, day.generated_volume_estimate, day.injected_volume)
```

The new models are importable as `SmartFeedInPeriod`, `SmartFeedInDay`,
`FeedInDaySummary`, `FeedInInterval`, `FeedInSessionStatus` and
`FeedInPriceType` from the package or `python_frank_energie.feed_in_sessions`.

| Scope | Selected fields | Unit observed |
| --- | --- | --- |
| Period | `periodGeneratedVolume`, `periodGeneratedVolumeEstimate`, `periodInjectedVolume` | kWh |
| Period | `periodSavings`, `periodBonus` | EUR |
| Period rows | `result`, `cumulativeResult`, `bonus`, `cumulativeBonus` | EUR |
| Day | `generatedVolume`, `generatedVolumeEstimate`, `injectedVolume` | kWh |
| Day | `savings`, `bonus` | EUR |
| Intervals | `generatedVolume`, `generatedVolumeEstimate` | kWh |
| Intervals | `price`, associated with the day `intervalPriceType` | EUR/kWh for observed ALL_IN |

Authorized provider evidence from 2026-12-27 confirmed both app selections,
including the observed `PROCESSED` status and `ALL_IN` price type. Unknown
nonblank status/price strings map to the corresponding `UNKNOWN` member
without logging arbitrary provider values. Null numeric fields and status
fields stay null; zero remains zero; missing selected fields or malformed
non-null values raise `RequestException`. A successful explicit null root
returns `None`; an empty row list stays empty. Mismatching device identity,
calendar bounds, duplicate dates, and invalid or overlapping interval bounds
are rejected. Timestamps retain their offsets and are not assumed to be UTC;
day duration and number of intervals are not fixed.

Neither period rows nor intervals provide injection volume in the observed
selection; they never acquire a volume derived from another field. The
provider totals, savings and bonus are independent. Do not equate savings to
export income or reconstruct settlement from the observed arithmetic. Units
and numerical structure are confirmed for the observed product/account;
measurement method, support across provider/site combinations, DST responses
from the actual service and complete settlement semantics remain unverified.

These new on-demand models do not change existing inventory, summary,
enrollment, legacy `SmartFeedInSessionData` or `FeedInSession` construction,
or Home Assistant behavior. The normal transport propagates authentication,
network and rate-limit errors; an unsupported or malformed session response is
not interpreted as zero generation or proof of absent hardware.
