"""HMAC-SHA256 webhook signature generation and verification."""

from __future__ import annotations

import hashlib
import hmac
import time


class SignatureError(ValueError):
    """Raised when signature configuration or input is invalid."""


class HMACSHA256:
    """Generate and verify WebhookLab's version 1 HMAC signatures.

    Signature format:
        v1=<hexadecimal HMAC-SHA256 digest>

    When a timestamp is supplied, the signed message is:
        ASCII(timestamp) + b"." + raw_payload

    The timestamp is passed separately to verify(). It is not trusted
    until its signature has been successfully verified.
    """

    VERSION = "v1"

    @staticmethod
    def _validate_payload(payload: bytes) -> None:
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")

    @staticmethod
    def _validate_secret(secret: str | bytes) -> bytes:
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        elif not isinstance(secret, bytes):
            raise TypeError("secret must be str or bytes")

        if not secret:
            raise SignatureError("secret must not be empty")

        return secret

    @staticmethod
    def _validate_timestamp(timestamp: int | None) -> None:
        if timestamp is not None:
            if isinstance(timestamp, bool) or not isinstance(timestamp, int):
                raise TypeError("timestamp must be an integer")

            if timestamp < 0:
                raise ValueError("timestamp must not be negative")

    @classmethod
    def _message(
        cls,
        payload: bytes,
        timestamp: int | None,
    ) -> bytes:
        if timestamp is None:
            return payload

        return str(timestamp).encode("ascii") + b"." + payload

    @classmethod
    def sign(
        cls,
        payload: bytes,
        secret: str | bytes,
        *,
        timestamp: int | None = None,
    ) -> str:
        """Generate a version 1 HMAC-SHA256 signature."""
        cls._validate_payload(payload)
        secret_bytes = cls._validate_secret(secret)
        cls._validate_timestamp(timestamp)

        message = cls._message(payload, timestamp)

        digest = hmac.new(
            secret_bytes,
            message,
            hashlib.sha256,
        ).hexdigest()

        return f"{cls.VERSION}={digest}"

    @classmethod
    def verify(
        cls,
        payload: bytes,
        secret: str | bytes,
        signature: str,
        *,
        timestamp: int | None = None,
        tolerance_seconds: int | None = None,
        now: int | None = None,
    ) -> bool:
        """Verify a signature and optionally enforce timestamp tolerance.

        If tolerance_seconds is provided, timestamp is mandatory.
        The clock value can be injected through now for deterministic tests.

        Returns False for malformed or incorrect signatures.
        Raises TypeError or ValueError for invalid configuration.
        """
        cls._validate_payload(payload)
        secret_bytes = cls._validate_secret(secret)
        cls._validate_timestamp(timestamp)

        if not isinstance(signature, str):
            raise TypeError("signature must be a string")

        if tolerance_seconds is not None:
            if (
                isinstance(tolerance_seconds, bool)
                or not isinstance(tolerance_seconds, int)
            ):
                raise TypeError("tolerance_seconds must be an integer")

            if tolerance_seconds < 0:
                raise ValueError("tolerance_seconds must not be negative")

            if timestamp is None:
                raise ValueError(
                    "timestamp is required when tolerance is configured"
                )

            current_time = int(time.time()) if now is None else now

            if isinstance(current_time, bool) or not isinstance(current_time, int):
                raise TypeError("now must be an integer")

            if current_time < 0:
                raise ValueError("now must not be negative")

            if abs(current_time - timestamp) > tolerance_seconds:
                return False

        elif now is not None:
            raise ValueError("now can only be used with tolerance_seconds")

        if not signature.startswith(f"{cls.VERSION}="):
            return False

        supplied_digest = signature[len(cls.VERSION) + 1:]

        if len(supplied_digest) != 64:
            return False

        expected_signature = cls.sign(
            payload,
            secret_bytes,
            timestamp=timestamp,
        )

        expected_digest = expected_signature.split("=", maxsplit=1)[1]

        return hmac.compare_digest(
            supplied_digest,
            expected_digest,
        )
