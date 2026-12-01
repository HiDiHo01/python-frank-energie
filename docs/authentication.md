# Authentication

## Overview

The Frank Energie API uses JWT-based authentication.

The `login` mutation returns two tokens.

- `authToken` (access token)
- `refreshToken` (refresh token)

The client stores these values in `python_frank_energie.models.Authentication`.
It can also start with tokens provided through its constructor. See the
[comparison of authentication models](ARCHITECTURE.md#the-two-authentication-models)
for the separate package-exported class.

## Token Expiration

The runtime model extracts the JWT `exp` claim into UTC expiry metadata
when available. Its `is_expired` property uses a five-minute renewal margin.
With unknown expiry, a nonempty access token with at least three dot-separated
parts is due for renewal. Refresh-token expiry is exposed as metadata.

## Authentication State

`FrankEnergie.is_authenticated` is a property that checks for a nonempty
access token in the current credential object.

`await client.validate_authentication()` checks local credential presence
under the per-client credential lock. It returns `False` if credentials are absent
or renewal raises `AuthException` or `AuthRequiredException`. Request failures
such as `RateLimitException` and `NetworkError` can propagate.
It returns `True` only when a nonempty local access token is present after
any required renewal. When renewal is not due, it makes no provider request.
Consequently, `True` does not prove that the provider still accepts the token:
a revoked but not-yet-expired token can pass this local check.

When validation overlaps another credential transition, a waiting call
rechecks the current credentials after acquiring the lock. It returns
`False` if a successful logout or rejected refresh has cleared them.

## Important Design Decision

Keep the local authentication check independent of expiry so the client can
renew an expired access token.

## Current Authentication Lifecycle

1. Before sending an operation, the client checks whether the access token
   is due for renewal. The `RenewToken` operation skips this check.
2. A successful renewal installs the returned credentials and lets the
   original request proceed. A renewal failure prevents that request from
   being sent.

A renewal request that raises `RefreshTokenInvalidException` clears the
credential object. A rate-limited renewal keeps it intact. See
[rate-limit errors](rate-limits.md) for the retry hint. A successful
`logout()` also clears the credential object.

## Concurrent Renewal Protection

Login, renewal, and logout serialize their requests and local credential
updates under a per-client lock. Expiry-driven renewal checks again after
acquiring the lock. A direct `renew_token()` call still forces a request
using the credentials current when it acquires the lock. When login or logout
triggers renewal during request preparation, the task that owns the lock
can perform that renewal within the same transition.

The lock covers credential changes. Unrelated requests can remain in flight.
Cancellation propagates and releases the lock for the next transition.

## Authorization Headers

When the credential object exists, GraphQL operations automatically receive
the current access token in the bearer header.

```text
Authorization: Bearer <authToken>
```

The `RenewToken` operation is exempt from authenticated-header injection and token-refresh prechecks to avoid recursive renewal loops.

## Home Assistant Integration

The consuming application owns credential persistence, reauthentication, and
retry scheduling. After an operation that may automatically renew credentials,
applications must persist both **current** tokens, not just the original
`login()` result: `renew_token()` replaces the client's credential object,
while the operation triggering automatic renewal does not return the new pair.

Use `client.get_tokens()` after the operation to read both current values as
an `(access_token, refresh_token)` tuple. It returns `None` when credentials
are absent. A partial pair supplied at construction uses an empty string for
the omitted token. The getter is synchronous and performs no request.
Store the pair securely and keep it out of diagnostics and logs.

The deprecated `client.auth` property still returns the current
`Authentication` object and logs a deprecation message. The writable
`client.access_token` and `client.refresh_token` attributes remain available
for older callers. They start at `None`, and assignments to them have no
effect on the credentials used by the SDK. See the
[Home Assistant boundary](ARCHITECTURE.md#home-assistant-boundary).

## Security Considerations

JWT expiration timestamps are parsed and stored locally. They guide renewal
timing. The provider determines whether it accepts the token.

## Future Improvements

See the [proposed refactoring sequence](ARCHITECTURE.md#proposed-refactoring-sequence).
