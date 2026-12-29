# SPDX-License-Identifier: GPL-3.0-only
"""Vérifie la validation, les constats et la simulation du moteur IPv4."""

import unittest

from engine import MAX_RULES, findings, normalize, simulate


def rule(rule_id="r1", **changes):
    return {
        "device": "pare-feu",
        "id": rule_id,
        "src": "192.0.2.0/24",
        "dst": "198.51.100.10/32",
        "proto": "tcp",
        "port": "443",
        "action": "allow",
        "enabled": True,
        "log": True,
        "owner": "Réseau",
        **changes,
    }


class NormalizeTests(unittest.TestCase):
    def test_normalizes_without_mutating_input(self):
        source = rule(
            src="192.0.2.13/24",
            dst="0.0.0.0/0",
            port="00443-443",
            proto=" TCP ",
            ignore=True,
        )
        actual = normalize([source])[0]
        self.assertEqual(actual, rule(dst="any"))
        self.assertEqual(source["src"], "192.0.2.13/24")
        self.assertEqual(normalize([actual]), [actual])

    def test_rejects_bad_schema_and_values(self):
        without_owner = rule()
        del without_owner["owner"]
        invalid = [
            (None, "liste"),
            ([None], "objet"),
            ([without_owner], "owner"),
            ([rule(enabled=1)], "booléen"),
            ([rule(log="false")], "booléen"),
            ([rule(src="2001:db8::/32")], "IPv4"),
            ([rule(dst="198.51.100.0/33")], "IPv4"),
            ([rule(src="192.0.2.0/255.255.255.0")], "CIDR"),
            ([rule(port="65536")], "65535"),
            ([rule(port="443-80")], "croissante"),
            ([rule(port="0")], "65535"),
            ([rule(action="accept")], "allow ou deny"),
            ([rule(proto="icmp")], "tcp ou udp ou any"),
            ([rule(), rule()], "déjà utilisé"),
            ([None] * (MAX_RULES + 1), str(MAX_RULES)),
        ]
        for value, error in invalid:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                normalize(value)

    def test_same_id_on_different_devices(self):
        self.assertEqual(len(normalize([rule(), rule(device="second")])), 2)


class FindingsTests(unittest.TestCase):
    def test_recognizes_exact_duplicate_and_conflicting_shadow(self):
        rules = [
            rule("allow-public", proto="any", port="440-450"),
            rule("duplicate", proto="any", port="440-450"),
            rule("deny-https", src="192.0.2.15/32", action="deny"),
        ]
        actual = [
            (item["id"], item["severity"], item["code"]) for item in findings(rules)
        ]
        self.assertEqual(
            actual,
            [("duplicate", "low", "duplicate"), ("deny-https", "high", "shadowed")],
        )

    def test_partial_overlaps_disabled_rules_and_other_devices_do_not_shadow(self):
        rules = [
            rule(
                "inactive", src="any", dst="any", proto="any", port="any", enabled=False
            ),
            rule("allow-a", src="192.0.2.0/24", port="440-445"),
            rule("allow-b", src="192.0.2.0/25", port="443-450"),
            rule("allow-udp", src="192.0.2.0/25", port="444", proto="udp"),
            rule("other", src="192.0.2.20", port="444", device="second"),
        ]
        self.assertEqual(findings(rules), [])

    def test_reports_broad_access_logging_and_owner(self):
        rules = [
            rule(
                src="any", dst="any", proto="any", port="1-65535", log=False, owner="  "
            )
        ]
        actual = [(item["severity"], item["code"]) for item in findings(rules)]
        self.assertEqual(
            actual,
            [
                ("high", "broad-access"),
                ("low", "logging-disabled"),
                ("low", "owner-missing"),
            ],
        )


class SimulateTests(unittest.TestCase):
    def test_first_active_rule_on_requested_device(self):
        rules = [
            rule("second-device", device="second", action="deny"),
            rule("inactive", enabled=False, action="deny"),
            rule("denied", src="192.0.2.2", action="deny"),
            rule("allowed", port="440-450"),
        ]
        self.assertEqual(
            simulate(rules, "pare-feu", "192.0.2.2", "198.51.100.10", "tcp", 443),
            {"action": "deny", "id": "denied"},
        )
        self.assertEqual(
            simulate(rules, "pare-feu", "192.0.2.3", "198.51.100.10", "TCP", "450"),
            {"action": "allow", "id": "allowed"},
        )

    def test_no_matching_rule_denies(self):
        self.assertEqual(
            simulate([rule()], "pare-feu", "192.0.2.2", "198.51.100.10", "udp", 443),
            {"action": "deny", "id": None},
        )

    def test_rejects_invalid_flow(self):
        invalid = [
            ("192.0.2.2/32", "udp", 443),
            ("192.0.2.2", "any", 443),
            ("192.0.2.2", "udp", "any"),
            ("192.0.2.2", "udp", True),
            ("192.0.2.2", "udp", 65536),
        ]
        for source, protocol, port in invalid:
            with (
                self.subTest(source=source, protocol=protocol, port=port),
                self.assertRaises(ValueError),
            ):
                simulate([], "pare-feu", source, "198.51.100.10", protocol, port)


if __name__ == "__main__":
    unittest.main()
