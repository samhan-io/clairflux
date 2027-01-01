# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier que le catalogue reflète tous les profils déclarés."""

import json
import unittest

from tools.generate_technology_catalogue import OUTPUT, SOURCE, render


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
            "id": "sample", "vendor": "Example", "product": "Device",
            "versions": "Non précisée", "kind": "other",
        }
        with self.assertRaisesRegex(ValueError, "double"):
            render([record, record])


if __name__ == "__main__":
    unittest.main()
