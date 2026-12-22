"""Security tests for HMAC-SHA256 signature handling."""

import unittest

from webhooklab.signatures import HMACSHA256, SignatureError


class TestHMACSHA256(unittest.TestCase):

    def setUp(self):
        self.payload = b'{"event":"payment.completed","amount":1500}'
        self.secret = "webhook-test-secret"

    def test_sign_returns_versioned_signature(self):
        signature = HMACSHA256.sign(self.payload, self.secret)

        self.assertTrue(signature.startswith("v1="))
        self.assertEqual(len(signature), 67)

    def test_valid_signature_is_accepted(self):
        signature = HMACSHA256.sign(self.payload, self.secret)

        self.assertTrue(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                signature,
            )
        )

    def test_modified_payload_is_rejected(self):
        signature = HMACSHA256.sign(self.payload, self.secret)

        self.assertFalse(
            HMACSHA256.verify(
                b'{"event":"payment.completed","amount":9999}',
                self.secret,
                signature,
            )
        )

    def test_wrong_secret_is_rejected(self):
        signature = HMACSHA256.sign(self.payload, self.secret)

        self.assertFalse(
            HMACSHA256.verify(
                self.payload,
                "another-secret",
                signature,
            )
        )

    def test_modified_signature_is_rejected(self):
        signature = HMACSHA256.sign(self.payload, self.secret)
        modified = signature[:-1] + (
            "0" if signature[-1] != "0" else "1"
        )

        self.assertFalse(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                modified,
            )
        )

    def test_unknown_signature_version_is_rejected(self):
        signature = HMACSHA256.sign(self.payload, self.secret)
        unknown = signature.replace("v1=", "v2=", 1)

        self.assertFalse(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                unknown,
            )
        )

    def test_malformed_signature_is_rejected(self):
        self.assertFalse(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                "v1=not-a-valid-digest",
            )
        )

    def test_empty_secret_is_rejected(self):
        with self.assertRaises(SignatureError):
            HMACSHA256.sign(self.payload, "")

    def test_non_bytes_payload_is_rejected(self):
        with self.assertRaises(TypeError):
            HMACSHA256.sign("not-bytes", self.secret)

    def test_bytes_secret_is_supported(self):
        signature = HMACSHA256.sign(
            self.payload,
            self.secret.encode("utf-8"),
        )

        self.assertTrue(
            HMACSHA256.verify(
                self.payload,
                self.secret.encode("utf-8"),
                signature,
            )
        )

    def test_timestamp_signature(self):
        timestamp = 1797948000

        signature = HMACSHA256.sign(
            self.payload,
            self.secret,
            timestamp=timestamp,
        )

        self.assertTrue(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                signature,
                timestamp=timestamp,
            )
        )

    def test_timestamp_tolerance_accepts_recent_event(self):
        now = 1797948000
        timestamp = now - 30

        signature = HMACSHA256.sign(
            self.payload,
            self.secret,
            timestamp=timestamp,
        )

        self.assertTrue(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                signature,
                timestamp=timestamp,
                tolerance_seconds=60,
                now=now,
            )
        )

    def test_timestamp_tolerance_rejects_old_event(self):
        now = 1797948000
        timestamp = now - 120

        signature = HMACSHA256.sign(
            self.payload,
            self.secret,
            timestamp=timestamp,
        )

        self.assertFalse(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                signature,
                timestamp=timestamp,
                tolerance_seconds=60,
                now=now,
            )
        )

    def test_timestamp_is_part_of_signature(self):
        signature = HMACSHA256.sign(
            self.payload,
            self.secret,
            timestamp=1797948000,
        )

        self.assertFalse(
            HMACSHA256.verify(
                self.payload,
                self.secret,
                signature,
                timestamp=1797948001,
            )
        )

    def test_timestamp_required_for_tolerance(self):
        signature = HMACSHA256.sign(self.payload, self.secret)

        with self.assertRaises(ValueError):
            HMACSHA256.verify(
                self.payload,
                self.secret,
                signature,
                tolerance_seconds=60,
            )

    def test_negative_tolerance_rejected(self):
        signature = HMACSHA256.sign(self.payload, self.secret)

        with self.assertRaises(ValueError):
            HMACSHA256.verify(
                self.payload,
                self.secret,
                signature,
                tolerance_seconds=-1,
            )

    def test_boolean_timestamp_rejected(self):
        with self.assertRaises(TypeError):
            HMACSHA256.sign(
                self.payload,
                self.secret,
                timestamp=True,
            )


if __name__ == "__main__":
    unittest.main()
