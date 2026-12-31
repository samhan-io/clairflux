# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la cible, la projection et les bornes sans connexion réseau."""

import io
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import equipment
import ssh_collect

STATUS = """FGT # get system status
Version: FortiGate-VM64-KVM v7.6.6,build1234,261230 (GA)
Serial-Number: FGVMLAB123
Current virtual domain: root
"""
POLICY = """FGT # show firewall policy
config firewall policy
    edit 71
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set action accept
        set status enable
        set logtraffic all
    next
end
FGT # exit
"""


class FixtureProcess:
    returncode = 0

    def __init__(self, data):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(data)
        self.waited = False
        self.killed = False

    def __enter__(self):
        return self

    def __exit__(self, *values):
        self.stdout.close()

    def wait(self, timeout=None):
        self.waited = True
        return self.returncode

    def kill(self):
        self.returncode = 1
        self.killed = True


class SSHCollectTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        folder = Path(self.directory.name)
        self.database = folder / "data.sqlite"
        self.key = folder / "SSH key"
        self.hosts = folder / "known hosts"
        self.key.write_text("test-only")
        self.hosts.write_text("test-only")
        with closing(sqlite3.connect(self.database)) as db, db:
            equipment.init(db)
            db.executescript("""
                CREATE TABLE instance (mode);
                INSERT INTO instance VALUES ('server');
                CREATE TABLE accounts (name, role, provider);
                INSERT INTO accounts VALUES ('svc-ssh', 'editor', 'local');
                INSERT INTO equipment VALUES
                    ('fg-lab','FG-LAB','fortinet-fortigate','ssh','192.0.2.10',2222,
                    'VM','7.6.6','Lab','root',0,1);
            """)

    def run_collect(
        self, action="status", serial="FGVMLAB123", account="svc-ssh", revision=1
    ):
        return ssh_collect.run(
            self.database,
            account,
            "FG-LAB",
            action,
            "ssh-reader",
            self.key,
            self.hosts,
            serial,
            revision,
        )

    def test_strict_host_key_and_projection(self):
        with (
            patch("ssh_collect.shutil.which", return_value="/system/ssh"),
            patch("ssh_collect._read", return_value=STATUS + POLICY) as read,
            patch(
                "ssh_collect.collect.submit_rows", return_value={"status": "created"}
            ) as submit,
        ):
            self.assertEqual(self.run_collect("policy"), {"status": "created"})
            argv, script = read.call_args.args
            self.assertEqual(argv[-3:], ["2222", "--", "192.0.2.10"])
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("GlobalKnownHostsFile=none", argv)
            self.assertIn(
                f'UserKnownHostsFile="{self.hosts.resolve().as_posix()}"', argv
            )
            self.assertIn("PasswordAuthentication=no", argv)
            self.assertEqual(script, b"get system status\nshow firewall policy\nexit\n")
            rows = submit.call_args.args[-1]
            self.assertEqual(rows[0]["origin"]["number"], "71")
            self.assertEqual(
                submit.call_args.kwargs,
                {"vdom": "root", "equipment_revision": 1, "equipment_transport": "ssh"},
            )
            self.assertNotIn("Serial-Number", str(submit.call_args))

    def test_probe_and_pinning(self):
        with (
            patch("ssh_collect.shutil.which", return_value="/system/ssh"),
            patch("ssh_collect._read", return_value=STATUS) as read,
            patch("ssh_collect.collect.submit_rows") as submit,
        ):
            self.assertEqual(self.run_collect()["version"], "v7.6.6")
            with self.assertRaisesRegex(ValueError, "série"):
                self.run_collect(serial="OTHER")
            read.return_value = STATUS.replace("domain: root", "domain: DMZ")
            with self.assertRaisesRegex(ValueError, "VDOM"):
                self.run_collect()
            read.reset_mock()
            with self.assertRaises(PermissionError):
                self.run_collect(account="unauthorized")
            with self.assertRaisesRegex(ValueError, "obsolète"):
                self.run_collect(revision=2)
            read.assert_not_called()
            submit.assert_not_called()

    def test_truncated_oversized_and_blocked_host(self):
        for value in ("192.0.2.5;echo", "-oProxyCommand=test", "r@host", "fe80::1%12"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ssh_collect._host(value)
        with self.assertRaisesRegex(ValueError, "interrompue"):
            ssh_collect._policy(POLICY + "\n--More--", "FG-LAB")
        process = FixtureProcess(b"0123456789")
        with (
            patch("ssh_collect.collect.LIMIT", 6),
            patch("ssh_collect.subprocess.Popen", return_value=process) as start,
            self.assertRaisesRegex(ValueError, "volumineuse"),
        ):
            ssh_collect._read(["ssh"], b"exit\n")
        self.assertTrue(process.killed)
        self.assertTrue(process.waited)
        self.assertFalse(start.call_args.kwargs["shell"])
