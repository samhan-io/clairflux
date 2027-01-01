# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier que le catalogue reflète tous les profils déclarés."""

import json
import unittest

from equipment_drivers import EQUIPMENT_DRIVERS, transports
from tools.generate_technology_catalogue import (
    API_SCOPES,
    OUTPUT,
    SOURCE,
    SSH_SCOPES,
    render,
)


class TechnologyCatalogueTests(unittest.TestCase):
    def test_generated_document_covers_each_source_profile(self):
        records = json.loads(SOURCE.read_text(encoding="utf-8"))
        document = render(records)
        self.assertEqual(document, OUTPUT.read_text(encoding="utf-8"))
        self.assertIn(f"Profils recensés : {len(records)}.", document)
        for item in records:
            self.assertIn(f"`{item['id']}`", document)
            self.assertIn(f"{item['vendor']} — {item['product']}", document)

    def test_duplicate_profile_ids_are_rejected(self):
        record = {
            "id": "sample",
            "vendor": "Example",
            "product": "Device",
            "versions": "Non précisée",
            "kind": "other",
        }
        with self.assertRaisesRegex(ValueError, "double"):
            render([record, record])

    def test_registered_transports_and_capabilities_stay_in_sync(self):
        records = {
            item["id"]: item for item in json.loads(SOURCE.read_text(encoding="utf-8"))
        }
        registered = transports()
        self.assertEqual(
            {driver for drivers in EQUIPMENT_DRIVERS.values() for driver in drivers},
            set(API_SCOPES),
        )
        self.assertEqual(
            {key for key, modes in registered.items() if "ssh" in modes},
            set(SSH_SCOPES),
        )
        for key, modes in registered.items():
            with self.subTest(profile=key):
                document = render([records[key]])
                self.assertIn(
                    f"- Transports du registre. {', '.join(modes).upper()}.", document
                )
                for driver in EQUIPMENT_DRIVERS[key]:
                    self.assertIn(f"- API · `{driver}`", document)
        for _, _, doc in (*API_SCOPES.values(), *SSH_SCOPES.values()):
            self.assertTrue((OUTPUT.parent / doc).is_file(), doc)

    def test_profile_without_driver_has_no_registered_transport(self):
        records = json.loads(SOURCE.read_text(encoding="utf-8"))
        record = next(item for item in records if item["id"] not in EQUIPMENT_DRIVERS)
        document = render([record])
        self.assertIn("Aucun pilote natif associé", document)
        self.assertNotIn("- API ·", document)
        self.assertNotIn("- SSH ·", document)


if __name__ == "__main__":
    unittest.main()
