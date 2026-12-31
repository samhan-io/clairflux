# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la liaison des jetons et la création concurrente du coffre."""

import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from tls_vault import seal, unseal

DEVICE = "ADC-01"
ORIGIN = "https://adc.lab.test:443"


class VaultTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "instance.sqlite"
        self.folder = self.path.with_name("instance.sqlite.tls-vault")
        self.key = self.folder / "master.key"

    def test_isolation(self):
        token = "jeton-de-test"
        data = seal(self.path, DEVICE, ORIGIN, token)
        self.assertNotEqual(data, seal(self.path, DEVICE, ORIGIN, token))
        self.assertNotIn(token, data)
        self.assertEqual(unseal(self.path, DEVICE, ORIGIN, data), token)
        for device, origin, value in (
            ("ADC-02", ORIGIN, data),
            (DEVICE, ORIGIN + "3", data),
            (DEVICE, ORIGIN, data[:4] + ("A" if data[4] != "A" else "B") + data[5:]),
            (DEVICE, ORIGIN, token),
            (DEVICE, ORIGIN, "v1.%%%"),
        ):
            with self.assertRaises(ValueError) as error:
                unseal(self.path, device, origin, value)
            self.assertNotIn(token, str(error.exception))
        self.key.unlink()
        with self.assertRaises(ValueError):
            unseal(self.path, DEVICE, ORIGIN, data)
        self.assertFalse(self.key.exists())

    def test_concurrent_initialization(self):
        tokens = [f"test-{n}" for n in range(32)]
        with ThreadPoolExecutor(12) as pool:
            results = list(
                pool.map(lambda token: seal(self.path, DEVICE, ORIGIN, token), tokens)
            )
        self.assertEqual(
            [unseal(self.path, DEVICE, ORIGIN, data) for data in results], tokens
        )
        self.assertEqual(list(self.folder.iterdir()), [self.key])
        self.assertEqual(self.key.stat().st_size, 32)
        self.key.write_bytes(b"corrompue")
        with self.assertRaises(ValueError):
            seal(self.path, DEVICE, ORIGIN, "test")
        self.assertEqual(self.key.read_bytes(), b"corrompue")

    def test_invalid_token(self):
        for value in ("", None, "foo bar", "a\nb", "é", "a" * 4097):
            with self.assertRaises(ValueError):
                seal(self.path, DEVICE, ORIGIN, value)
        self.assertFalse(self.folder.exists())

    @unittest.skipIf(os.name == "nt", "Permissions POSIX")
    def test_permissions(self):
        data = seal(self.path, DEVICE, ORIGIN, "test")
        for path in (self.folder, self.key):
            mode = path.stat().st_mode
            self.assertFalse(mode & 0o077)
            path.chmod(mode | 0o004)
            with self.assertRaises(ValueError):
                unseal(self.path, DEVICE, ORIGIN, data)
            path.chmod(mode)
        other = self.folder / "other.key"
        self.key.rename(other)
        self.key.symlink_to(other)
        with self.assertRaises(ValueError):
            unseal(self.path, DEVICE, ORIGIN, data)
