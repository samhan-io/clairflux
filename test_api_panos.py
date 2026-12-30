# SPDX-License-Identifier: GPL-3.0-only
"""Vérifications hors réseau de la collecte PAN-OS active."""

import unittest
from urllib.parse import parse_qs, urlsplit

import engine
from connectors.panos import fetch

EXPECTED_XPATH = (
    "/config/devices/entry/vsys/entry[@name='vsys1']"
    "|/config/shared/address|/config/shared/address-group"
    "|/config/shared/service|/config/shared/service-group"
)
RULE = """
<entry name="applications" uuid="simulation">
  <from><member>lan</member></from><to><member>dmz</member></to>
  <source><member>machines</member></source>
  <destination><member>any</member></destination>
  <application><member>any</member></application>
  <service><member>bundle</member></service>
  <log-start>yes</log-start><log-end>no</log-end>
  <action>allow</action>
</entry>
"""
LOCAL_OBJECTS = """
<zone><entry name="lan"/><entry name="dmz"/></zone>
<address>
  <entry name="local"><ip-netmask>2001:db8:20::2</ip-netmask></entry>
</address>
<address-group>
  <entry name="machines"><static><member>bureau</member><member>local</member></static></entry>
</address-group>
<service>
  <entry name="api">
    <protocol><udp><port>8443, 9000-9010</port></udp></protocol>
  </entry>
</service>
<service-group>
  <entry name="bundle"><members><member>web</member><member>api</member></members></entry>
</service-group>
"""
SHARED = """
  <address><entry name="bureau"><ip-range>192.0.2.4-192.0.2.5</ip-range></entry></address>
  <service-group><entry name="web"><members><member>service-https</member></members></entry></service-group>
"""
ZONES = {"from_zone": "lan", "to_zone": "dmz"}


def _response(payload):
    return f'<?xml version="1.0"?><response status="success"><result>{payload}</result></response>'.encode()


class _Firewall:
    device = "firewall-test"
    secret = "cle-factice"

    def __init__(self, rule=RULE, local=LOCAL_OBJECTS, shared=SHARED, default=""):
        self.calls = []
        self.responses = {
            EXPECTED_XPATH: _response(
                f'<entry name="vsys1">{local}<rulebase>'
                f"<security><rules>{rule}</rules></security>{default}"
                f"</rulebase></entry>{shared}"
            ),
        }

    def request(self, method, path, headers=None, body=None):
        parsed = urlsplit(path)
        query = parse_qs(parsed.query)
        assert parsed.path == "/api/"
        assert query == {
            "type": ["config"],
            "action": ["show"],
            "xpath": query["xpath"],
        }
        assert (
            method == "GET" and body is None and headers == {"X-PAN-KEY": self.secret}
        )
        assert self.secret not in path
        xpath = query["xpath"][0]
        self.calls.append(xpath)
        return self.responses[xpath]


class PanosApiTests(unittest.TestCase):
    def test_collection_expands_static_groups_and_preserves_order(self):
        firewall = _Firewall()
        rules = fetch(firewall, ZONES)
        self.assertEqual(firewall.calls, [EXPECTED_XPATH])
        self.assertEqual(
            {(row["src"], row["dst"], row["proto"], row["port"]) for row in rules[:6]},
            {
                (source, target, protocol, port)
                for source, target in (
                    ("192.0.2.4/31", "any"),
                    ("2001:db8:20::2/128", "any6"),
                )
                for protocol, port in (
                    ("tcp", "443"),
                    ("udp", "8443"),
                    ("udp", "9000-9010"),
                )
            },
        )
        self.assertTrue(all(row["log"] and row["enabled"] for row in rules[:6]))
        self.assertEqual(
            [row["origin"] for row in rules[:6]],
            [{"vendor": "PAN-OS", "ref": "simulation"}] * 6,
        )
        self.assertTrue(all("origin" not in row for row in rules[6:]))
        self.assertEqual([row["action"] for row in rules], ["allow"] * 6 + ["deny"] * 2)
        self.assertEqual(
            engine.simulate(
                rules, firewall.device, "2001:db8:20::2", "2001:db8:ff::1", "udp", 9002
            ),
            {
                "action": "allow",
                "id": "applications [6]",
                "origin": {"vendor": "PAN-OS", "ref": "simulation"},
            },
        )

    def test_zone_projection_respects_intra_and_interzone_and_defaults(self):
        override = """
        <default-security-rules><rules><entry name="intrazone-default">
        <action>drop</action><log-end>yes</log-end>
        </entry></rules></default-security-rules>
        """
        firewall = _Firewall(
            rule=RULE.replace(
                "<action>allow", "<rule-type>interzone</rule-type><action>allow"
            ),
            default=override,
        )
        rows = fetch(firewall, {"from_zone": "lan", "to_zone": "lan"})
        self.assertEqual(
            [(row["id"], row["action"], row["src"], row["log"]) for row in rows],
            [
                ("intrazone-default", "deny", "any", True),
                ("intrazone-default [2]", "deny", "any6", True),
            ],
        )
        with self.assertRaisesRegex(ValueError, "exige from_zone et to_zone"):
            fetch(firewall, {})

    def test_refuses_lossy_rule_or_group(self):
        scenarios = [
            (
                RULE.replace("<application><member>any", "<application><member>ssl"),
                LOCAL_OBJECTS,
                "application",
            ),
            (
                RULE.replace("<member>bundle", "<member>application-default"),
                LOCAL_OBJECTS,
                "application-default",
            ),
            (RULE, LOCAL_OBJECTS.replace("<member>web", "<member>bundle"), "cycle"),
            (
                RULE,
                LOCAL_OBJECTS.replace(
                    "<port>8443", "<source-port>1234</source-port><port>8443"
                ),
                "port source",
            ),
            (
                RULE.replace("<action>", "<schedule>bureau</schedule><action>"),
                LOCAL_OBJECTS,
                "horaire",
            ),
        ]
        for rule, objects, reason in scenarios:
            with (
                self.subTest(reason=reason),
                self.assertRaisesRegex(ValueError, reason),
            ):
                fetch(_Firewall(rule, objects), ZONES)

    def test_invalid_options_stop_before_network(self):
        firewall = _Firewall()
        for options in ({"vsys": "v'|/*"}, {"from_zone": "dmz"}, {"bad": True}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                fetch(firewall, options)
        self.assertEqual(firewall.calls, [])

    def test_error_response_is_safe_and_dtd_is_rejected(self):
        firewall = _Firewall()
        firewall.responses[EXPECTED_XPATH] = (
            b'<response status="error"><msg>cle-factice</msg></response>'
        )
        with self.assertRaisesRegex(ValueError, "refusée") as error:
            fetch(firewall, {})
        self.assertNotIn(firewall.secret, str(error.exception))
        firewall.responses[EXPECTED_XPATH] = (
            b'<!DOCTYPE response [<!ENTITY x "test">]><response status="success"/>'
        )
        with self.assertRaisesRegex(ValueError, "XML invalide"):
            fetch(firewall, {})
