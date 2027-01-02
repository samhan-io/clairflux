# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la confidentialité et la liaison des identifiants de collecte."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import device_vault
import tls_vault


class DeviceVaultTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "instance.sqlite"
        self.context = (
            self.path,
            "FW-Étage",
            "https://fw.lab.test:443",
            1,
            "stormshield",
        )

    def test_roundtrip(self):
        pair = ("Équipe réseau", "configuration accès 9!")
        data = device_vault.seal(*self.context, *pair)
        self.assertNotEqual(data, device_vault.seal(*self.context, *pair))
        for value in pair:
            self.assertNotIn(value, data)
        self.assertEqual(device_vault.unseal(*self.context, data), pair)

    def test_isolation_and_tampering(self):
        data = device_vault.seal(*self.context, "lecteur", "c0nfig")
        for index, value in (
            (0, self.path.with_name("another.sqlite")),
            (1, "FW-Deux"),
            (2, "https://other.lab.test:443"),
            (3, 2),
            (4, "fortigate"),
        ):
            context = list(self.context)
            context[index] = value
            with (
                self.subTest(field=index),
                self.assertRaisesRegex(ValueError, "inaccessibles"),
            ):
                device_vault.unseal(*context, data)
        prefix, payload = data.split(".", 1)
        modified = prefix + "." + ("A" if payload[0] != "A" else "B") + payload[1:]
        for corrupted in (modified, data[:-8], data + "%%%%"):
            with self.assertRaisesRegex(ValueError, "inaccessibles"):
                device_vault.unseal(*self.context, corrupted)

    def test_tls_and_device_contexts_differ(self):
        path, device, origin, revision, _ = self.context
        token = "test-api"
        tls = tls_vault.seal(path, device, origin, token)
        with self.assertRaisesRegex(ValueError, "inaccessibles"):
            device_vault.unseal(path, device, origin, revision, "bigip", tls)
        # Changer le préfixe ne suffit pas à réutiliser un secret d'une autre fonction.
        with self.assertRaisesRegex(ValueError, "inaccessibles"):
            device_vault.unseal(
                path, device, origin, revision, "bigip", "device-v1." + tls[3:]
            )
        device_blob = device_vault.seal(
            path, device, origin, revision, "bigip", "", token
        )
        with self.assertRaisesRegex(ValueError, "inaccessible"):
            tls_vault.unseal(path, device, origin, "v1." + device_blob.split(".", 1)[1])

    def test_validation(self):
        for kind, user, secret in (
            ("stormshield", "", "mot de passe"),
            ("stormshield", "lecteur", "secret\n"),
            ("stormshield", "lecteur" * 100, "secret"),
            ("stormshield", "lecteur", "x" * 4097),
            ("fortigate", "lecteur", "token"),
            ("panos", "", "clé"),
            ("bigip", "", "avec espace"),
        ):
            with self.subTest(kind=kind), self.assertRaises(ValueError) as error:
                device_vault.seal(*self.context[:-1], kind, user, secret)
            self.assertNotIn(secret, str(error.exception))
        self.assertFalse(self.path.with_name("instance.sqlite.tls-vault").exists())
