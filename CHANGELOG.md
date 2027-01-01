# Changelog

## Unreleased

### Added

- Read one selected PV device with `smart_pv_system_details()`, including separate system/panel installation dates and the advertised edit-capability flag; preserve legacy inventory and summary contracts (#367).

- Add explicit Smart Battery connection initiation and independent pending-request and session-device reads, with typed private results and no automatic redirect or replay (#363).

- Read advertised Smart Battery brands, connection modes and providers with `smart_battery_supported_brands()`; keep multiple options for each brand and distinguish a successful empty catalogue from null or a failed read (#361).

- Read Smart Trading enrollment for one site with `user_smart_trading(site_reference=...)`. The new `UserSmartTradingStatus` keeps activation, terms, onboarding and both availability flags separate, even when the creation timestamp is null (#359).

### Fixed

- `smart_battery_sessions()` no longer requests `periodFrankSlim`. Frank Energie now rejects that field, which made the whole query fail and return `None`. `period_frank_slim` is kept but is now `None`; read `period_breakdown_frank_slim` instead.

## 2026.12.27 - 2026-12-27

### Added

- Request annual weighted prices with `weighted_average_prices_for_year()`. Opt in to all-in prices, provisional cost fields and granularity on existing Insights calls with `include_details=True`. The SDK preserves partial periods and provider totals (#332).
- Select a site with `site_reference=` on Smart Battery and Smart PV inventories and on Smart Charging and Smart Feed-In enrollment reads. Omitting it preserves account-level queries (#332).
- Opt in to verified Smart Battery period results with `smart_battery_sessions_enhanced()` and read one selected day with `smart_battery_session_details()` (#337). Independent typed models retain provider-reported nullable volumes, amounts, provisional compensation and interval values; existing default session queries and models remain unchanged. No extra polling or fallback.
- Read Smart Feed-In generation, estimate, injection, savings and bonus independently via `smart_feed_in_sessions()` and `smart_feed_in_session_details()`; new typed on-demand period/day results preserve null and zero without changing legacy model fields (#339).

### Fixed

- Parse the case-sensitive Smart Battery session field `fairUsePolicyVerified` correctly. Use the new optional `fair_use_policy_verified` attribute for true, false or unknown; the legacy boolean `fairuse_policy_verified` remains available (#336; Home Assistant #550).
- Bind the supplied site in the `EnodeChargers` GraphQL document. Site-specific reads never retry without the site. Redact provider errors for these reads and period usage (#332).
- Preserve usable legacy usage data alongside unclassified GraphQL errors. Detailed reads require error-free results. Sensitive reads now report malformed UTF-8 through the same safe error as invalid JSON (#332).
- Reject malformed calendar periods and distinguish a missing `userSmartFeedIn` root from explicit null (#332).
- Preserve Smart Feed-In activation when `userCreatedAt` and `userId` are null. Callers should check `user_created_at` and `user_id` for `None` before using them. Timestamps without an offset still use UTC. Explicit offsets now convert to UTC without changing the instant (#332).

- Declare `python-dateutil` as a runtime dependency so installing the distribution alone no longer fails on import.

### Maintenance

- Add independent, privacy-preserving battery and Smart Feed-In session diagnostics with offline regression tests. Preserve valid period evidence when day decoding fails and load live diagnostic credentials/site configuration from a single local environment snapshot (#338, #340, #342).
- Refresh the runtime/development lock metadata, development tools and documentation builder. Migrate release-note formatting to Release Drafter v8 without changing publication permissions (#344).

## 2026.12.16 - 2026-12-16

### Added

- Expose independent Smart Battery activity, connection and grid-congestion status enums and nullable summary fields, including the observed `NO_RECENT_DATA` and `OFFLINE` connection values (#288, #292, #322). Missing status data stays distinct from explicit `UNKNOWN`. Provider-specific transitions and the inferred congestion state `ACTIVE` remain unverified.
- Recognize the Enode power delivery state `PLUGGED_IN:FAULT` as `PLUGGED_IN_FAULT` (#306).

### Fixed

- Preserve the observed Smart Battery connection status `OFFLINE` instead of mapping it to `UNKNOWN` (#322).
- Improve privacy-safe battery status diagnostics and distinguish backend battery detail timeouts from network failures.
- Serialize client credential transitions and preserve caller-owned HTTP sessions and existing Enode model import paths through the authentication, transport and model refactoring.

### Removed

- Stop setting a process-wide Windows asyncio event-loop policy in the SDK; the consuming application owns its event loop.
- Remove the unsupported `meter_readings()` GraphQL operation and its obsolete `DailyConsumption` and `EnergyConsumption` models. No verified replacement query is available.
- Remove `MonthSummary.old_from_dict()`. Callers must use `MonthSummary.from_dict()` and account for its stricter payload validation.

### Maintenance

- Refresh runtime and development dependency locks and replace the incompatible Safety scanner with pip-audit.
- Improve CI, documentation and release synchronization guidance. Keep the SDK independent of Home Assistant and the declared Python minimum at 3.12.
