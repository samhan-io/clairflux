# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier que l'approche d'une échéance ne fait pas conclure à un refus TLS."""

import unittest
from datetime import UTC, datetime, timedelta, timezone

import tls_diagnostic as tls


class TLSExpiry(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 31, 12, tzinfo=UTC)
        self.row = tls.demo("backend.test", self.now)[0]
        self.row["server"].update(handshake="success", alert="", expires_at="")

    def test_expiry_window_and_boundaries(self):
        for remaining, soon, expired in (
            (timedelta(days=30, microseconds=1), False, False),
            (timedelta(days=30), True, False),
            (timedelta(microseconds=1), True, False),
            (timedelta(0), False, True),
            (timedelta(seconds=-1), False, True),
        ):
            with self.subTest(remaining=remaining):
                expiry = (self.now + remaining).astimezone(timezone(timedelta(hours=2)))
                self.row["client"]["expires_at"] = expiry.isoformat()
                result = tls.diagnose(self.row, self.now)
                self.assertIs(result["client"]["expires_soon"], soon)
                self.assertIs(result["client"]["expired"], expired)
                self.assertEqual(
                    result["status"], "risk" if soon or expired else "observed"
                )
                self.assertEqual(result["client"]["handshake"], "success")
                self.assertEqual(result["blocked_at"], "")

    def test_no_alert_for_stale_future_missing_or_disabled_leg(self):
        self.row["client"]["expires_at"] = (self.now + timedelta(days=1)).isoformat()
        for offset in (timedelta(minutes=6), timedelta(seconds=-1)):
            with self.subTest(offset=offset):
                result = tls.diagnose(self.row, self.now + offset)
                self.assertIsNone(result["client"]["expires_soon"])
                self.assertEqual(result["status"], "unknown")
        self.row["client"].update(enabled=False, handshake="unknown")
        result = tls.diagnose(self.row, self.now)
        self.assertIsNone(result["client"]["expires_soon"])
        self.assertIsNone(result["server"]["expires_soon"])

    def test_server_alert_and_expired_client_take_precedence(self):
        self.row["server"]["expires_at"] = (self.now + timedelta(days=1)).isoformat()
        result = tls.diagnose(self.row, self.now)
        self.assertTrue(result["server"]["expires_soon"])
        self.assertEqual(result["status"], "risk")
        self.assertIn("bientôt", result["message"])
        self.row["client"]["expires_at"] = self.now.isoformat()
        result = tls.diagnose(self.row, self.now)
        self.assertTrue(result["server"]["expires_soon"])
        self.assertIn("expiré", result["message"])

    def test_blocked_client_keeps_precedence_and_skips_server(self):
        expiry = (self.now + timedelta(days=1)).isoformat()
        self.row["client"].update(
            expires_at=expiry, handshake="failed", alert="unknown_ca"
        )
        self.row["server"].update(expires_at=expiry, handshake="unknown")
        result = tls.diagnose(self.row, self.now)
        self.assertTrue(result["client"]["expires_soon"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["blocked_at"], "client")
        self.assertIsNone(result["server"]["expires_soon"])
