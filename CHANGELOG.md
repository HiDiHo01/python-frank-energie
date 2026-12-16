# Changelog

## Unreleased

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
