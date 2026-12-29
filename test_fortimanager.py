# SPDX-License-Identifier: GPL-3.0-only
"""Vérifie le transport FortiManager et la lecture CMDB sans équipement."""

import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from connectors.fortigate import fetch as fetch_direct
from connectors.fortimanager import fetch
from test_api_fortigate import FixtureClient, page, policy, refs


class FixtureManager(FixtureClient):
    device = "paris-lan-wan"
    device_name = "FGT-Paris"
    adom = "root"

    def request(self, method, path, headers=None, body=None):
        assert method == "POST"
        assert path == "/jsonrpc"
        assert headers == {
            "Authorization": f"Bearer {self.secret}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        assert self.secret.encode() not in body
        rpc = json.loads(body)
        assert rpc.keys() == {"id", "method", "params"}
        assert rpc["id"] == len(self.requests) + 1
        assert rpc["method"] == "exec"
        assert len(rpc["params"]) == 1
        param = rpc["params"][0]
        assert param["url"] == "sys/proxy/json"
        data = param["data"]
        assert data.keys() == {"action", "resource", "target"}
        assert data["action"] == "get"
        assert data["target"] == [f"adom/{self.adom}/device/{self.device_name}"]
        cmdb = FixtureClient.request(
            self,
            "GET",
            data["resource"],
            headers={k: v for k, v in headers.items() if k != "Content-Type"},
        )
        return json.dumps(self.reply(rpc["id"], json.loads(cmdb))).encode()

    def reply(self, request_id, cmdb):
        return {
            "id": request_id,
            "result": [
                {
                    "url": "sys/proxy/json",
                    "status": {"code": 0},
                    "data": [
                        {
                            "status": {"code": 0},
                            "target": self.device_name,
                            "response": cmdb,
                        }
                    ],
                }
            ],
        }


class FortiManagerTests(unittest.TestCase):
    def test_paged_dual_stack_matches_direct_collection(self):
        proxy = FixtureManager()
        proxy.adom = "Europe"
        proxy.vdom = "production"
        proxy.answers["firewall/policy", 0] = page(
            [policy(20, srcintf=refs("lan"), dstintf=refs("wan"))],
            limit_reached=True,
            next_idx=1,
        )
        proxy.answers["firewall/policy", 1] = page(
            [policy(10, srcaddr6=refs("all"), dstaddr6=refs("v6net"), action="deny")]
        )
        options = {
            "vdom": proxy.vdom,
            "src_interfaces": ["lan"],
            "dst_interfaces": ["wan"],
        }
        direct = FixtureClient()
        direct.device = proxy.device
        direct.vdom = proxy.vdom
        direct.answers = proxy.answers
        rows = fetch(
            proxy, {**options, "device_name": proxy.device_name, "adom": proxy.adom}
        )
        self.assertEqual(rows, fetch_direct(direct, options))
        self.assertEqual([row["id"] for row in rows], ["20", "10:1", "10:2"])
        self.assertEqual(
            [parse_qs(urlsplit(req[1]).query)["start"] for req in proxy.requests[:2]],
            [["0"], ["1"]],
        )

    def test_rejects_malformed_options_without_network(self):
        proxy = FixtureManager()
        for options in (
            None,
            {},
            {"device_name": "../other"},
            {"device_name": "branch?other"},
            {"device_name": "fgt", "adom": "/group/All_FortiGate"},
            {"device_name": "fgt", "extra": "anything"},
            {"device_name": "fgt", "vdom": "../../"},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                fetch(proxy, options)
        self.assertEqual(proxy.requests, [])

    def test_rejects_errors_at_each_response_layer(self):
        cases = (
            (("error",), {"code": -11}, "JSON-RPC"),
            (("id",), 2, "JSON-RPC"),
            (("id",), True, "JSON-RPC"),
            (("result",), [], "enveloppe invalide pour le proxy"),
            (("result", 0, "url"), "sys/status", "URL du proxy"),
            (("result", 0, "status", "code"), -11, "code -11"),
            (("result", 0, "status", "code"), False, "statut absent ou invalide"),
            (("result", 0, "data"), [{}, {}], "enveloppe invalide pour le FortiGate"),
            (("result", 0, "data", 0, "status", "code"), -1, "code -1"),
            (("result", 0, "data", 0, "target"), "other", "cible ou enveloppe"),
            (("result", 0, "data", 0, "response"), None, "cible ou enveloppe"),
            (
                ("result", 0, "data", 0, "response", "http_status"),
                403,
                "enveloppe CMDB",
            ),
            (("result", 0, "data", 0, "response", "vdom"), "other", "enveloppe CMDB"),
        )
        for keys, value, message in cases:
            with self.subTest(keys=keys, value=value):
                proxy = FixtureManager()
                reply = proxy.reply(1, {"vdom": proxy.vdom, **page([])})
                node = reply
                for key in keys[:-1]:
                    node = node[key]
                node[keys[-1]] = value
                with (
                    patch.object(proxy, "reply", return_value=reply),
                    self.assertRaisesRegex(ValueError, message),
                ):
                    fetch(proxy, {"device_name": proxy.device_name})

    def test_rejects_duplicate_json_fields(self):
        proxy = FixtureManager()
        with (
            patch.object(proxy, "request", return_value=b'{"id":1,"id":2}'),
            self.assertRaisesRegex(ValueError, "réponse JSON invalide"),
        ):
            fetch(proxy, {"device_name": proxy.device_name})

    def test_rejects_invalid_bearer_without_network(self):
        proxy = FixtureManager()
        proxy.secret = "foo\r\nAuthorization: bar"
        with self.assertRaisesRegex(ValueError, "jeton API absent ou invalide"):
            fetch(proxy, {"device_name": proxy.device_name})
        self.assertEqual(proxy.requests, [])


if __name__ == "__main__":
    unittest.main()
