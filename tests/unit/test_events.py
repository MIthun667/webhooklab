"""Tests for the immutable webhook event model."""

import unittest
from datetime import datetime

from webhooklab import WebhookEvent


class TestWebhookEvent(unittest.TestCase):

    def test_create_event(self):
        event = WebhookEvent(
            event_id="evt_001",
            event_type="payment.completed",
            body=b'{"amount":100}',
        )

        self.assertEqual(event.event_id, "evt_001")
        self.assertEqual(event.event_type, "payment.completed")
        self.assertEqual(event.body, b'{"amount":100}')

    def test_headers_are_normalized(self):
        event = WebhookEvent(
            event_id="evt_002",
            event_type="order.created",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )

        self.assertEqual(
            event.headers["content-type"],
            "application/json",
        )

    def test_headers_are_immutable(self):
        event = WebhookEvent(
            event_id="evt_003",
            event_type="order.created",
            body=b"{}",
            headers={"X-Event-ID": "123"},
        )

        with self.assertRaises(TypeError):
            event.headers["x-event-id"] = "456"

    def test_event_is_immutable(self):
        event = WebhookEvent(
            event_id="evt_004",
            event_type="order.created",
            body=b"{}",
        )

        with self.assertRaises(AttributeError):
            event.event_id = "changed"

    def test_empty_event_id_is_rejected(self):
        with self.assertRaises(ValueError):
            WebhookEvent(
                event_id="",
                event_type="order.created",
                body=b"{}",
            )

    def test_empty_event_type_is_rejected(self):
        with self.assertRaises(ValueError):
            WebhookEvent(
                event_id="evt_005",
                event_type="",
                body=b"{}",
            )

    def test_non_bytes_body_is_rejected(self):
        with self.assertRaises(TypeError):
            WebhookEvent(
                event_id="evt_006",
                event_type="order.created",
                body='{"amount":100}',
            )

    def test_naive_datetime_is_rejected(self):
        with self.assertRaises(ValueError):
            WebhookEvent(
                event_id="evt_007",
                event_type="order.created",
                body=b"{}",
                received_at=datetime(2026, 12, 22),
            )

    def test_default_timestamp_is_timezone_aware(self):
        event = WebhookEvent(
            event_id="evt_008",
            event_type="order.created",
            body=b"{}",
        )

        self.assertIsNotNone(event.received_at.tzinfo)
        self.assertIsNotNone(event.received_at.utcoffset())

    def test_from_json(self):
        event = WebhookEvent.from_json(
            event_id="evt_009",
            event_type="payment.completed",
            payload={"amount": 1500, "currency": "BDT"},
        )

        self.assertEqual(
            event.json_payload,
            {"amount": 1500, "currency": "BDT"},
        )

        self.assertEqual(
            event.headers["content-type"],
            "application/json",
        )

    def test_json_serialization_is_deterministic(self):
        first = WebhookEvent.from_json(
            event_id="evt_010",
            event_type="test",
            payload={"b": 2, "a": 1},
        )

        second = WebhookEvent.from_json(
            event_id="evt_011",
            event_type="test",
            payload={"a": 1, "b": 2},
        )

        self.assertEqual(first.body, second.body)

    def test_duplicate_normalized_headers_are_rejected(self):
        with self.assertRaises(ValueError):
            WebhookEvent(
                event_id="evt_012",
                event_type="test",
                body=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "content-type": "text/plain",
                },
            )

    def test_invalid_json_payload_is_rejected(self):
        with self.assertRaises(ValueError):
            WebhookEvent.from_json(
                event_id="evt_013",
                event_type="test",
                payload={"amount": float("nan")},
            )


if __name__ == "__main__":
    unittest.main()
