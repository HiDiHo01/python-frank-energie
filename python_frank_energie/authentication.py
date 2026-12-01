"""Authentication handling for Frank Energie integration."""

# python_frank_energie/authentication.py

import base64
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timezone

from ._authentication import DEFAULT_TOKEN_RENEWAL_MARGIN, extract_token_payload, token_needs_renewal
from .exceptions import AuthException

_LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class Authentication:
    """Public snake_case authentication model for standalone consumers.

    Attributes:
        authToken: The token to use for authenticated requests.
        refreshToken: The token to use to renew the authToken.
    """

    auth_token: str
    refresh_token: str
    version: str | None = None
    token_expires_at: datetime | None = None
    refresh_token_expires_at: datetime | None = None
    TOKEN_RENEWAL_MARGIN = DEFAULT_TOKEN_RENEWAL_MARGIN

    @staticmethod
    def from_dict(data: dict[str, object]) -> "Authentication":
        """Parse the response from the login or renewToken mutation.

        Args:
            data: The response dictionary containing token information.

        Raises:
            AuthException: If the response contains errors or is malformed.

        Returns:
            An Authentication instance with tokens.
        """
        _LOGGER.debug("Authentication response keys: %s", list(data))

        errors = data.get("errors")
        if isinstance(errors, list) and errors and isinstance(errors[0], dict):
            raise AuthException(errors[0].get("message", "Unknown authentication error"))

        inner = data.get("data")
        if not isinstance(inner, dict):
            raise AuthException("Missing 'data' in authentication response")

        payload = Authentication._extract_payload(inner)

        auth_token = payload.get("authToken") if payload else None
        refresh_token = payload.get("refreshToken") if payload else None
        if not isinstance(auth_token, str) or not isinstance(refresh_token, str):
            raise AuthException("Unexpected response: Missing or incomplete payload")

        return Authentication(auth_token=auth_token, refresh_token=refresh_token)

    @staticmethod
    def _extract_payload(
        data: dict[str, object],
    ) -> dict[str, object] | None:
        """Extract the login or renewToken payload from the unwrapped GraphQL data.

        Args:
            data: The GraphQL response's ``data`` object.

        Returns:
            The payload dict if present.
        """
        return extract_token_payload(data)

    @property
    def is_expired(self) -> bool:
        """Return True when the token should be refreshed."""
        return token_needs_renewal(self.authToken, self.token_expires_at, self.TOKEN_RENEWAL_MARGIN)

    @property
    def is_refresh_token_expired(self) -> bool:
        """Return True when the refresh token is expired or approaching expiry."""
        return token_needs_renewal(self.refreshToken, self.refresh_token_expires_at, DEFAULT_TOKEN_RENEWAL_MARGIN)

    def auth_token_valid(self, tz: timezone = UTC) -> bool:
        """Check if authToken is still valid according to the expiration timestamp.

        Decodes the JWT payload via base64 (without signature verification) to
        read the ``exp`` claim.  We are a client — we do not hold the server's
        signing key and do not need to verify the signature here; the server
        validates it when the token is actually used for an API call.

        Args:
            tz: The timezone to compare against. Defaults to UTC.

        Returns:
            True if the token has not expired; otherwise, False.
        """
        try:
            # JWT is three base64url segments separated by '.'; payload is index 1
            payload_b64 = self.authToken.split(".")[1]
            # base64url uses '-' and '_'; restore padding
            payload_b64 += "=" * (4 - len(payload_b64) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        except Exception as err:
            _LOGGER.warning("Failed to decode authToken payload: %s", err)
            return False

        expiry = payload.get("exp")
        if not expiry:
            _LOGGER.warning("Token does not contain 'exp' field")
            return False

        return datetime.fromtimestamp(expiry, tz=UTC) > datetime.now(tz=tz)

    def auth_refresh_token_valid(self, tz: timezone = UTC) -> bool:
        """Check if authToken is still valid according to the expiration timestamp.

        Decodes the JWT payload via base64 (without signature verification) to
        read the ``exp`` claim.  We are a client — we do not hold the server's
        signing key and do not need to verify the signature here; the server
        validates it when the token is actually used for an API call.

        Args:
            tz: The timezone to compare against. Defaults to UTC.

        Returns:
            True if the token has not expired; otherwise, False.
        """
        try:
            # JWT is three base64url segments separated by '.'; payload is index 1
            payload_b64 = self.refreshToken.split(".")[1]
            # base64url uses '-' and '_'; restore padding
            payload_b64 += "=" * (4 - len(payload_b64) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        except Exception as err:
            _LOGGER.warning("Failed to decode refreshToken payload: %s", err)
            return False

        refresh_expiry = payload.get("exp")
        if not refresh_expiry:
            _LOGGER.warning("Token does not contain 'exp' field")
            return False

        return datetime.fromtimestamp(refresh_expiry, tz=UTC) > datetime.now(tz=tz)

    @property
    def authToken(self) -> str:
        """Backward compatibility alias."""
        return self.auth_token

    @property
    def refreshToken(self) -> str:
        """Backward compatibility alias."""
        return self.refresh_token

    def __repr__(self) -> str:
        """Hide sensitive token values."""
        return "Authentication(auth_token=***, refresh_token=***)"


@dataclass
class AuthenticationResult:
    """Class to hold authentication result after login or refresh.

    Attributes:
        authToken: The current valid auth token.
        refreshToken: The token used to refresh the auth token.
    """

    authToken: str
    refreshToken: str
