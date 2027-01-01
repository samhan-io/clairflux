# SPDX-License-Identifier: GPL-3.0-only
"""Les diagnostics HTTP et transport ne révèlent aucune donnée secrète."""

import http.client
import socket
import ssl
import unittest
from urllib.error import URLError

import device_errors


class DeviceErrorTests(unittest.TestCase):
    def test_dns_tls_timeout_and_refusal(self):
        for exc, stage in (
            (socket.gaierror(-2, "private secret"), "dns"),
            (ssl.SSLCertVerificationError("token"), "tls"),
            (TimeoutError("secret"), "network"),
            (ConnectionRefusedError("password"), "network"),
        ):
            with self.subTest(stage=stage):
                result = device_errors.diagnostic(exc)
                self.assertFalse(result["ok"])
                self.assertEqual(result["stage"], stage)
                self.assertNotIn("secret", str(result))
                self.assertNotIn("password", str(result))

    def test_http_status(self):
        for code, text in (
            (401, "Authentification refusée"),
            (403, "Accès interdit"),
            (404, "introuvable"),
            (429, "Limite"),
            (503, "indisponible"),
        ):

            class ResponseError(Exception):
                status = code

            result = device_errors.diagnostic(ResponseError("private token"))
            self.assertEqual(result["stage"], "http")
            self.assertIn(text, result["message"])
            self.assertIn(str(code), str(result["details"]))
            self.assertNotIn("private token", str(result))

    def test_unknown_value_error_is_redacted(self):
        result = device_errors.diagnostic(
            ValueError("private token embedded in malformed response")
        )
        self.assertNotIn("private token", str(result))
        self.assertEqual(result["stage"], "validation")
        result = device_errors.diagnostic(
            ValueError("Réponse HTTPS non acceptée (401).")
        )
        self.assertIn("Authentification refusée", result["message"])

    def test_urllib_and_unknown(self):
        self.assertEqual(
            device_errors.diagnostic(URLError(TimeoutError("private")))["stage"],
            "network",
        )
        self.assertEqual(
            device_errors.diagnostic(http.client.RemoteDisconnected("secret"))["stage"],
            "network",
        )
        result = device_errors.diagnostic(RuntimeError("secret token"))
        self.assertEqual(result["stage"], "internal")
        self.assertNotIn("secret", str(result))
