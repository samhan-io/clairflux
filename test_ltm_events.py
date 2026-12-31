# SPDX-License-Identifier: GPL-3.0-only
"""Formats LTM attestés et cas synthétiques de domaines et de dates."""

import json
import unittest
from datetime import UTC, datetime, timedelta, timezone
from unittest.mock import Mock

from connectors import ltm_events

NOW = datetime(2026, 1, 1, 0, 5, tzinfo=UTC)
V4 = (
    "Dec 31 18:59:54 bigip-1 warning tmm2[13476]: 01260013:4: "
    "SSL Handshake failed for TCP 192.0.2.1%10:63085 -> 198.51.100.2%10:443"
)
V6 = (
    "2026-01-01T00:00:31.343+00:00 bigip-1 info tmm[400]: 01260013:6: "
    "SSL Handshake failed for TCP [2001:0db8::1%12]:40987 -> 2001:db8::2%4.443"
)


class EventTests(unittest.TestCase):
    def test_scoped_ipv4_year_boundary_and_zone(self):
        zone = timezone(timedelta(hours=-5))
        event = ltm_events.parse(V4, now=NOW, tz=zone)
        self.assertEqual(event["observed_at"], "2025-12-31T23:59:54+00:00")
        self.assertEqual(event["src"], "192.0.2.1")
        self.assertEqual(event["src_port"], 63085)
        self.assertEqual(event["src_rd"], 10)
        self.assertEqual(event["dst_rd"], 10)
        self.assertEqual(event["code"], "01260013")
        self.assertEqual(len(event["reference"]), 64)
        self.assertIsNone(ltm_events.parse(V4, now=NOW, tz=None))

    def test_ipv6_normalization_and_deterministic_reference(self):
        event = ltm_events.parse(V6, now=NOW, tz=None)
        self.assertEqual(event["observed_at"], "2026-01-01T00:00:31.343000+00:00")
        self.assertEqual(event["src"], "2001:db8::1")
        self.assertEqual(event["dst"], "2001:db8::2")
        self.assertEqual(event["src_rd"], 12)
        self.assertEqual(event["dst_rd"], 4)
        self.assertEqual(event["port"], 443)
        plain = V6.replace("[2001:0db8::1%12]", "2001:db8::1%12").replace(
            "%4.443", "%4:443"
        )
        self.assertEqual(ltm_events.parse(plain, now=NOW, tz=None), event)
        unscoped = V6.replace("%12", "").replace("%4", "")
        self.assertIsNone(ltm_events.parse(unscoped, now=NOW, tz=None)["src_rd"])

    def test_reject_ambiguous_or_unattested_lines(self):
        for line in (
            V4.replace("01260013", "01260009"),
            V4.replace("%10:63085", "%65535:63085"),
            V4.replace(":443", ":0"),
            V4.replace("Dec 31", "Nov 31"),
            V4.replace("tmm2[", "bigd["),
            V4.replace("198.51.100.2%10:443", "[2001:db8::2%10]:443"),
            V4 + " expiration probable",
            V4 + "\n" + V4,
        ):
            with self.subTest(line=line):
                self.assertIsNone(ltm_events.parse(line, now=NOW, tz=UTC))

    def test_rest_read_only_envelope(self):
        client = Mock(secret="token")
        client.request.return_value = json.dumps(
            {
                "kind": "tm:sys:log:logstats",
                "generation": 0,
                "selfLink": "https://ignored.invalid/mgmt/tm/sys/log/ltm/stats",
                "apiRawValues": {
                    "apiAnonymous": "\nSys::Log\n---\n" + V4 + "\n" + V6 + "\n",
                },
            }
        )
        self.assertEqual(ltm_events.fetch(client), [V4, V6])
        client.request.assert_called_once_with(
            "GET",
            "/mgmt/tm/sys/log/ltm/stats?options=lines,200",
            headers={"X-F5-Auth-Token": "token"},
        )
        client.request.return_value = (
            '{"kind":"tm:sys:log:logstats","apiRawValues":'
            '{"apiAnonymous":"Maximum line count (10000) exceeded"}}'
        )
        with self.assertRaisesRegex(ValueError, "limite du serveur"):
            ltm_events.fetch(client)
        client.request.return_value = '{"code":400,"message":"raw log content"}'
        with self.assertRaisesRegex(ValueError, "hors format"):
            ltm_events.fetch(client)
