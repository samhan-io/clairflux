# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier le refus des réponses PAN-OS hors périmètre sur données synthétiques."""

import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from connectors import panos, panroutes
from test_api_panos import LOCAL_OBJECTS, RULE, SHARED, ZONES, _response
from test_panroutes import entry


class Scope(unittest.TestCase):
    def setUp(self):
        self.client = Mock(device="FW", secret="test-key")

    def test_refuse_visible_inherited_layers(self):
        for tag in ("pre-rulebase", "post-rulebase"):
            layer = f"<{tag}><security><rules>{RULE}</rules></security></{tag}>"
            for scope in ("result", "vsys", "rulebase"):
                with self.subTest(tag=tag, scope=scope):
                    self.client.request.return_value = _response(
                        f'<entry name="vsys1">{LOCAL_OBJECTS}'
                        f"{layer if scope == 'vsys' else ''}<rulebase>"
                        f"<security><rules>{RULE}</rules></security>"
                        f"{layer if scope == 'rulebase' else ''}</rulebase></entry>"
                        f"{SHARED}{layer if scope == 'result' else ''}"
                    )
                    with self.assertRaisesRegex(ValueError, "couches Panorama"):
                        panos.fetch(self.client, ZONES)

    def test_relay_requires_unique_requested_vsys(self):
        local = (
            f'<entry name="vsys2">{LOCAL_OBJECTS}<rulebase>'
            f"<security><rules>{RULE}</rules></security></rulebase></entry>"
        )
        options = dict(ZONES, vsys="vsys2", target="123456789")
        self.client.request.return_value = _response(local + SHARED)
        self.assertTrue(panos.fetch(self.client, options))
        query = parse_qs(urlsplit(self.client.request.call_args.args[1]).query)
        self.assertEqual(query["target"], ["123456789"])
        self.assertIn("entry[@name='vsys2']", query["xpath"][0])

        other = local.replace('name="vsys2"', 'name="vsys1"', 1)
        with self.subTest("autre VSYS"):
            self.client.request.return_value = _response(other + SHARED)
            with self.assertRaisesRegex(ValueError, "système virtuel"):
                panos.fetch(self.client, options)
        with self.subTest("deux VSYS"):
            self.client.request.return_value = _response(other + local + SHARED)
            with self.assertRaisesRegex(ValueError, "champ XML dupliqué"):
                panos.fetch(self.client, options)

    def test_routes_from_another_router_cannot_be_ignored(self):
        selected = entry()
        options = {"virtual_router": "default", "gateways": {"192.0.2.1": "R1"}}
        self.client.request.return_value = _response(selected)
        self.assertEqual(panroutes.fetch(self.client, options)[0]["next_hop"], "R1")
        for flags in ("AS", "S"):
            with self.subTest(flags=flags):
                other = entry(flags).replace(
                    "<virtual-router>default</virtual-router>",
                    "<virtual-router>autre</virtual-router>",
                )
                self.client.request.return_value = _response(selected + other)
                with self.assertRaises(ValueError):
                    panroutes.fetch(self.client, options)
