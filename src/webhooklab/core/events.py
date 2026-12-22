"""Immutable webhook event representation."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True, slots=True)
class WebhookEvent:
    """An immutable representation of an incoming webhook event.

    The original request body is preserved as bytes so that signature
    verification can operate on the exact received payload.
    """

    event_id: str
    event_type: str
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
    received_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )

    def __post_init__(self) -> None:
        if not isinstance(self.event_id, str) or not self.event_id.strip():
            raise ValueError("event_id must be a non-empty string")

        if not isinstance(self.event_type, str) or not self.event_type.strip():
            raise ValueError("event_type must be a non-empty string")

        if not isinstance(self.body, bytes):
            raise TypeError("body must be bytes")

        if not isinstance(self.headers, Mapping):
            raise TypeError("headers must be a mapping")

        normalized: dict[str, str] = {}

        for name, value in self.headers.items():
            if not isinstance(name, str) or not name:
                raise ValueError("header names must be non-empty strings")

            if not isinstance(value, str):
                raise TypeError("header values must be strings")

            normalized_name = name.lower()

            if normalized_name in normalized:
                raise ValueError(
                    f"Duplicate header after normalization: {normalized_name}"
                )

            normalized[normalized_name] = value

        if not isinstance(self.received_at, datetime):
            raise TypeError("received_at must be a datetime")

        if (
            self.received_at.tzinfo is None
            or self.received_at.utcoffset() is None
        ):
            raise ValueError("received_at must be timezone-aware")

        object.__setattr__(
            self,
            "headers",
            MappingProxyType(normalized),
        )

    @classmethod
    def from_json(
        cls,
        *,
        event_id: str,
        event_type: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str] | None = None,
        received_at: datetime | None = None,
    ) -> WebhookEvent:
        """Construct an event from a JSON-compatible mapping.

        JSON serialization is deterministic: keys are sorted and whitespace
        is removed. The resulting bytes are preserved as the event body.
        """
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")

        try:
            body = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("payload must contain valid JSON values") from exc

        event_headers = dict(headers or {})
        if not any(name.lower() == "content-type" for name in event_headers):
            event_headers["content-type"] = "application/json"

        kwargs: dict[str, Any] = {
            "event_id": event_id,
            "event_type": event_type,
            "body": body,
            "headers": event_headers,
        }

        if received_at is not None:
            kwargs["received_at"] = received_at

        return cls(**kwargs)

    @property
    def json_payload(self) -> Any:
        """Decode the original body as JSON."""
        try:
            return json.loads(self.body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Event body does not contain valid JSON") from exc
