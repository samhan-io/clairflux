# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the machine-readable defensive audit report."""

import json
import unittest

import compliance


def rule(identifier="r1", **changes):
    return {
        "device": "edge",
        "id": identifier,
        "src": "192.0.2.0/24",
        "dst": "198.51.100.8/32",
        "proto": "tcp",
        "port": "443",
        "action": "allow",
        "enabled": True,
        "log": True,
        "owner": "NetOps",
        **changes,
    }


class ComplianceReportTests(unittest.TestCase):
    def test_json_contract_and_counts(self):
        result = compliance.report(
            [
                rule("wide", src="any", dst="any", proto="any", port="any", log=False),
                rule("disabled", enabled=False),
            ]
        )
        self.assertEqual(result["schema"], "clairflux.audit.v1")
        self.assertEqual(result["status"], "review_required")
        self.assertEqual(result["summary"]["rule_count"], 2)
        self.assertEqual(result["summary"]["enabled_count"], 1)
        self.assertEqual(result["summary"]["findings_count"], len(result["findings"]))
        self.assertEqual(
            sum(result["summary"]["severity_counts"].values()), len(result["findings"])
        )
        json.dumps(result, ensure_ascii=False, allow_nan=False)
        broad = next(
            item for item in result["findings"] if item["code"] == "broad-access"
        )
        self.assertEqual(broad["nist_refs"][0]["control"], "AC-4")
        self.assertIn("ne démontre ni conformité", result["disclaimer"])

    def test_empty_policy_is_valid_and_does_not_mutate(self):
        source = []
        result = compliance.report(source)
        self.assertEqual(source, [])
        self.assertEqual(result["summary"]["rule_count"], 0)
        self.assertEqual(result["findings"], [])

    def test_review_aggregates_inventory_without_addresses(self):
        report = compliance.report([rule(log=False)])
        sample = compliance.evidence(
            report,
            {"devices": ["edge", "branch"]},
            [
                {"id": "edge", "archived": False, "host": "secret.invalid"},
                {"id": "branch", "archived": True},
            ],
            [{"base": 1, "status": "pending"}, {"base": 1, "status": "accepted"}],
        )
        by_id = {row["control"]: row["evidence"] for row in sample["controls"]}
        self.assertEqual(len(by_id), 7)
        self.assertTrue(by_id["CM-3"].startswith("1 décision"))
        self.assertIn("1 équipement", by_id["CM-8"])
        self.assertIn("1 constat", by_id["AU-12"])
        self.assertNotIn("secret.invalid", json.dumps(sample))
        self.assertNotIn("review", report)

    def test_invalid_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            compliance.report(None)
        invalid = rule(enabled=1)
        with self.assertRaisesRegex(ValueError, "booléen"):
            compliance.report([invalid])

    def test_findings_include_indicative_logging_mapping(self):
        result = compliance.report([rule(log=False)])
        item = next(
            item for item in result["findings"] if item["code"] == "logging-disabled"
        )
        self.assertEqual(
            [ref["control"] for ref in item["nist_refs"]], ["AU-2", "AU-12"]
        )
        self.assertTrue(
            all(
                ref["url"].startswith("https://csrc.nist.gov/")
                for ref in item["nist_refs"]
            )
        )


if __name__ == "__main__":
    unittest.main()
