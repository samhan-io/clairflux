# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la portée et les limites de la revue d’objets hors ligne."""

import json
import subprocess
import sys
import unittest
from hashlib import sha256
from pathlib import Path

from tools.review_objects import review

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "fixtures" / "vendors" / "fortigate.conf"
GROUPS = """
config firewall address
    edit "via groupe"
        set subnet 192.0.2.0 255.255.255.0
    next
    edit "exclu"
        set subnet 192.0.2.1 255.255.255.255
    next
    edit "seul"
        set subnet 192.0.2.3 255.255.255.255
    next
    edit "absent des liens"
        set comment "racine"
        set subnet 192.0.2.4 255.255.255.255
    next
end
config firewall addrgrp
    edit "racine"
        set member "intermédiaire"
    next
    edit "intermédiaire"
        set member "via groupe" "racine"
        set exclude enable
        set exclude-member "exclu"
    next
    edit "sans racine"
        set member "seul" "objet manquant"
    next
end
config firewall service custom
    edit "racine"
        set tcp-portrange 443
    next
end
config firewall service group
    edit "services"
        set member "racine"
    next
end
config firewall policy
    edit 20
        set status disable
        set srcaddr "racine" "all"
        set dstaddr "all"
        set service "services"
    next
end
"""


class ReviewObjects(unittest.TestCase):
    def test_group_reachability_and_namespace(self):
        result = review(GROUPS.encode("utf-8"))
        rows = {(row["family"], row["name"]): row for row in result["objects"]}
        self.assertEqual(rows["adresse", "racine"]["state"], "direct")
        for name in ("via groupe", "exclu"):
            item = rows["adresse", name]
            self.assertEqual(item["state"], "indirect")
            self.assertEqual(item["group_depth"], 2)
            self.assertEqual(item["policy"]["name"], "20")
            self.assertEqual(item["policy"]["field"], "srcaddr")
        self.assertEqual(rows["service", "racine"]["group_depth"], 1)
        self.assertEqual(
            rows["adresse", "exclu"]["references"][0]["field"], "exclude-member"
        )
        self.assertEqual(rows["adresse", "seul"]["state"], "groupe_seul")
        self.assertEqual(
            rows["adresse", "sans racine"]["state"], "sans_reference_dans_export"
        )
        self.assertEqual(
            rows["adresse", "absent des liens"]["state"], "sans_reference_dans_export"
        )
        self.assertEqual(
            [row["name"] for row in result["unresolved"]], ["objet manquant"]
        )

    def test_reject_unsupported_or_partial_structure(self):
        for text in (
            GROUPS.rstrip().removesuffix("end"),
            GROUPS.replace(
                "set status disable", 'set internet-service-name "hors portée"'
            ),
            GROUPS.replace('set srcaddr "racine"', 'set srcaddr "racine"all'),
            GROUPS.replace('edit "intermédiaire"', 'edit "racine"'),
            "config vdom\n" + GROUPS,
        ):
            with self.subTest(text=text[:30]), self.assertRaises(ValueError):
                review(text.encode("utf-8"))

    def test_cli_with_existing_fixture(self):
        run = subprocess.run(
            [sys.executable, "-m", "tools.review_objects", "--config", str(FIXTURE)],
            capture_output=True,
            check=True,
            cwd=ROOT,
        )
        result = json.loads(run.stdout)
        self.assertEqual(
            result["source_sha256"], sha256(FIXTURE.read_bytes()).hexdigest()
        )
        self.assertEqual(
            [row["state"] for row in result["objects"]], ["direct", "direct"]
        )
        self.assertEqual(result["unresolved"], [])
