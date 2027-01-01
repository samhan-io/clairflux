# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier le compteur de mémoire et les seuils du banc de charge."""

import argparse
import platform
import unittest
from unittest.mock import patch

from lab.load import evaluate_limits, peak_rss_bytes, positive_threshold


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "server_peak_rss_bytes": 64 * 1024**2,
            "results": [
                {"operation": "state", "users": 4, "p95_ms": 25, "success_rps": 50},
                {"operation": "mixed", "users": 13, "p95_ms": 42, "success_rps": 100},
            ],
        }

    def test_all_metrics_allow_equal_to_limit(self):
        limits, violations = evaluate_limits(
            self.report, max_p95_ms=42, min_success_rps=50, max_server_rss_mib=64
        )
        self.assertEqual(
            limits, {"p95_ms": 42, "success_rps": 50, "server_peak_rss_mib": 64}
        )
        self.assertEqual(violations, [])

    def test_failure_identifies_metric_and_scenario(self):
        _, violations = evaluate_limits(
            self.report, max_p95_ms=30, min_success_rps=60, max_server_rss_mib=32
        )
        self.assertEqual(
            [
                (hit["metric"], hit.get("operation"), hit["measured"])
                for hit in violations
            ],
            [
                ("p95_ms", "mixed", 42),
                ("success_rps", "state", 50),
                ("server_peak_rss_mib", None, 64.0),
            ],
        )

    def test_requested_measure_must_be_available(self):
        self.report["server_peak_rss_bytes"] = None
        self.report["results"][0]["p95_ms"] = None
        self.assertEqual(
            evaluate_limits(
                self.report,
                max_p95_ms=None,
                min_success_rps=None,
                max_server_rss_mib=None,
            ),
            ({}, []),
        )
        _, violations = evaluate_limits(
            self.report, max_p95_ms=50, min_success_rps=None, max_server_rss_mib=128
        )
        self.assertEqual([hit["measured"] for hit in violations], [None, None])

    def test_threshold_parser(self):
        self.assertEqual(positive_threshold("0.5"), 0.5)
        for value in ("0", "-1", "inf", "NaN"):
            with (
                self.subTest(value=value),
                self.assertRaises(argparse.ArgumentTypeError),
            ):
                positive_threshold(value)

    def test_peak_rss(self):
        if platform.system() in ("Windows", "Linux", "Darwin"):
            self.assertGreater(peak_rss_bytes(), 0)
        with patch("lab.load.platform.system", return_value="unknown"):
            self.assertIsNone(peak_rss_bytes())
