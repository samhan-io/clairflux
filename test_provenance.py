# SPDX-License-Identifier: GPL-3.0-only
"""Le contrôle doit refuser les ajouts sans provenance, y compris les ressources cachées."""

import unittest
from unittest.mock import patch

from tools import provenance as guard


class ProvenanceTests(unittest.TestCase):
    def record(self, data):
        return {
            "sha256": guard.digest(data),
            "license": "GPL-3.0-only",
            "origin": "test",
            "reviewed": "2026-12-30",
        }

    def test_inventory(self):
        data = b"image"
        record = self.record(data)
        self.assertIsNone(guard.inspect("site/test.png", data, record))
        self.assertTrue(guard.inspect("test.png", data, None))
        self.assertTrue(guard.inspect("test.png", b"other", record))
        self.assertTrue(guard.inspect("test.png", data, {**record, "license": ""}))
        with patch.object(guard, "EXCLUDED", {guard.digest(data)}):
            self.assertTrue(guard.inspect("renamed.bin", data, record))

    def test_ui(self):
        for text in [
            b"SecureTrack",
            b"ALGOSEC",
            b"<img src='https://example.org/a'>",
            b"url(data:image/png;base64,abc)",
        ]:
            self.assertTrue(guard.inspect("test.html", text, self.record(text)))
        self.assertIsNone(guard.inspect("docs/reference.md", b"SecureTrack", None))
        self.assertIsNone(guard.inspect("test.js", b"ok\r\n", self.record(b"ok\n")))
