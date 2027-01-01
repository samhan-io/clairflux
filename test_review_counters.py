# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier le lien entre un export et des relevés synthétiques."""

import hashlib
import json
import subprocess
import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.review_counters import MAX_BYTES, MAX_COUNTER, review

NOW = datetime(2026, 12, 31, 12, tzinfo=UTC)
RULE = {
    "device": "FW-A",
    "id": "R1",
    "src": "192.0.2.0/24",
    "dst": "198.51.100.0/24",
    "proto": "tcp",
    "port": "443",
    "action": "allow",
    "enabled": True,
    "log": True,
    "owner": "test",
    "origin": {"vendor": "fortinet", "number": "10"},
}


class ReviewCountersTests(unittest.TestCase):
    def setUp(self):
        rules = [
            RULE,
            dict(RULE, device="FW-B"),
            dict(RULE, id="R2"),
            dict(RULE, id="R3"),
        ]
        self.export = json.dumps(rules).encode()
        self.digest = hashlib.sha256(self.export).hexdigest()
        self.item = {
            "device": "FW-A",
            "id": "R1",
            "source": "relevé de recette",
            "observed_at": "2026-12-31T12:15:00+01:00",
            "hits": MAX_COUNTER,
        }

    def report(self, observations):
        counters = json.dumps(
            {"export_sha256": self.digest, "observations": observations}
        ).encode()
        return review(self.export, counters, now=NOW)

    def test_explicit_zero_unavailable_and_missing(self):
        result = self.report(
            [
                dict(self.item, id="R2", hits=None),
                dict(self.item, device="FW-B", hits=0),
                self.item,
            ]
        )
        self.assertEqual(result["export_sha256"], self.digest)
        first, zero, unavailable, missing = result["rules"]
        self.assertEqual(first["observed_at"], "2026-12-31T11:15:00+00:00")
        self.assertEqual(first["source"], self.item["source"])
        self.assertEqual(first["origin"], RULE["origin"])
        self.assertEqual(first["status"], "positive")
        self.assertEqual(first["hits"], str(MAX_COUNTER))
        self.assertEqual(
            (zero["device"], zero["status"], zero["hits"]), ("FW-B", "zero", "0")
        )
        self.assertEqual(unavailable["status"], "unavailable")
        self.assertIsNone(unavailable["hits"])
        self.assertEqual(missing["status"], "missing")
        self.assertNotIn("observed_at", missing)
        self.assertTrue(
            all(row["status"] == "missing" for row in self.report([])["rules"])
        )

    def test_reject_invalid_or_ambiguous_evidence(self):
        for rows in (
            [self.item, self.item],
            [dict(self.item, device="fw-a")],
            [dict(self.item, id="R 1")],
            [dict(self.item, hits=True)],
            [dict(self.item, hits=-1)],
            [dict(self.item, hits=1.5)],
            [dict(self.item, hits=MAX_COUNTER + 1)],
            [dict(self.item, source="a\nb")],
            [dict(self.item, observed_at="2026-12-31T10:00:00")],
            [dict(self.item, observed_at="2026-12-31T10:00:00-00:00")],
            [dict(self.item, observed_at="2026-12-31T10:00:00+00:60")],
            [dict(self.item, observed_at="2026-12-31T12:00:00.01Z")],
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.report(rows)

    def test_reject_wrong_input_file_or_format(self):
        valid = json.dumps({"export_sha256": self.digest, "observations": []}).encode()
        with self.assertRaisesRegex(ValueError, "Empreinte"):
            review(self.export + b"\n", valid, now=NOW)
        with self.assertRaisesRegex(ValueError, "dupliquée"):
            review(self.export, b'{"observations":[],"observations":[]}', now=NOW)
        with self.assertRaisesRegex(ValueError, "5 Mio"):
            review(b" " * (MAX_BYTES + 1), valid, now=NOW)

    def test_cli_writes_json_on_success_and_no_report_on_failure(self):
        with TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules.json"
            observations = Path(tmp) / "observations.json"
            rules.write_bytes(self.export)
            observations.write_text(
                json.dumps({"export_sha256": self.digest, "observations": []}),
                encoding="utf-8",
            )
            command = [
                sys.executable,
                "-B",
                "-m",
                "tools.review_counters",
                "--rules",
                str(rules),
                "--counters",
                str(observations),
            ]
            ok = subprocess.run(command, capture_output=True, check=True)
            self.assertEqual(json.loads(ok.stdout)["export_sha256"], self.digest)
            rules.write_bytes(self.export + b"\n")
            failure = subprocess.run(command, capture_output=True, check=False)
            self.assertEqual(failure.returncode, 2)
            self.assertFalse(failure.stdout)
