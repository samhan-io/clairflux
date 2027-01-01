# SPDX-License-Identifier: GPL-3.0-only
"""Réponses EC2 synthétiques et SDK simulé, sans identifiants AWS."""

import unittest
from unittest.mock import Mock, patch

import engine
from connectors import aws


class EC2(unittest.TestCase):
    def setUp(self):
        self.client = Mock(device="web")
        self.opts = {
            "region": "eu-west-3",
            "group_id": "sg-0123456789abcdef0",
            "direction": "ingress",
            "local_cidrs": ["10.0.0.4/32", "2001:db8::4/128"],
        }
        self.permission = {
            "IpProtocol": "tcp",
            "FromPort": 443,
            "ToPort": 443,
            "IpRanges": [{"CidrIp": "192.0.2.0/24", "Description": "web"}],
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            "UserIdGroupPairs": [],
            "PrefixListIds": [],
        }
        self.group = {
            "GroupId": self.opts["group_id"],
            "IpPermissions": [self.permission],
            "IpPermissionsEgress": [
                {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
            ],
        }
        self.response = {"SecurityGroups": [self.group]}

    def read(self, **changes):
        with patch.object(aws, "_describe", return_value=self.response) as call:
            rows = aws.fetch(self.client, {**self.opts, **changes})
        call.assert_called_once_with("eu-west-3", self.opts["group_id"])
        return rows

    def test_ingress(self):
        rows = self.read()
        self.assertEqual(len(rows), 2)
        for src, dst, port, action in [
            ("192.0.2.1", "10.0.0.4", 443, "allow"),
            ("192.0.2.1", "10.0.0.4", 80, "deny"),
            ("2001:db8::1", "2001:db8::4", 443, "allow"),
        ]:
            self.assertEqual(
                engine.simulate(rows, "web", src, dst, "tcp", port)["action"], action
            )
        self.assertEqual(
            self.read(local_cidrs=["10.0.0.4/32"])[0]["dst"], "10.0.0.4/32"
        )

    def test_egress(self):
        (row,) = self.read(direction="egress")
        self.assertEqual(
            (row["src"], row["dst"], row["proto"], row["port"]),
            ("10.0.0.4/32", "any", "any", "any"),
        )

    def test_order_and_ranges(self):
        self.permission.update(IpProtocol="udp", FromPort=20, ToPort=30)
        self.permission["IpRanges"].append({"CidrIp": "198.51.100.0/24"})
        rows = self.read()
        self.permission["IpRanges"].reverse()
        self.assertEqual(rows, self.read())
        self.assertEqual(rows[0]["port"], "20-30")

    def test_options(self):
        with patch.object(aws, "_describe") as call:
            for changes in [
                {"region": "https://bad"},
                {"group_id": "sg-invalid"},
                {"direction": "both"},
                {"local_cidrs": []},
                {"local_cidrs": ["10.0.0.1/24"]},
                {"secret": "x"},
            ]:
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    aws.fetch(self.client, {**self.opts, **changes})
            call.assert_not_called()

    def test_incomplete(self):
        for response in [
            dict(self.response, NextToken="more"),
            {"SecurityGroups": []},
            {"SecurityGroups": [self.group] * 2},
            {"SecurityGroups": [dict(self.group, GroupId="sg-00000000")]},
        ]:
            self.response = response
            with self.assertRaises(ValueError):
                self.read()

    def test_unsupported(self):
        for change in [
            {"IpProtocol": "icmp"},
            {"FromPort": 0},
            {"ToPort": True},
            {"PrefixListIds": [{}]},
            {"UserIdGroupPairs": [{}]},
            {"IpRanges": [{"CidrIp": "::/0"}]},
            {"Unrecognized": 1},
        ]:
            self.group["IpPermissions"] = [
                self.permission,
                dict(self.permission, **change),
            ]
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read()

    def test_sdk_boundary(self):
        sdk, config = Mock(), Mock()
        ec2 = sdk.client.return_value
        ec2.describe_security_groups.return_value = self.response
        with patch.dict(
            "sys.modules", {"boto3": sdk, "botocore": Mock(), "botocore.config": config}
        ):
            self.assertEqual(len(aws.fetch(self.client, self.opts)), 2)
            sdk.client.assert_called_once_with(
                "ec2", region_name="eu-west-3", config=config.Config.return_value
            )
            ec2.describe_security_groups.assert_called_once_with(
                GroupIds=[self.opts["group_id"]]
            )
            ec2.close.assert_called_once()
            ec2.describe_security_groups.side_effect = RuntimeError("secret-test")
            with self.assertRaises(ValueError) as error:
                aws.fetch(self.client, self.opts)
            self.assertNotIn("secret-test", str(error.exception))
            self.assertEqual(ec2.close.call_count, 2)

    def test_sdk_uses_bounded_trusted_endpoint(self):
        sdk, config = Mock(), Mock()
        ec2 = sdk.client.return_value
        ec2.describe_security_groups.return_value = self.response
        with patch.dict(
            "sys.modules", {"boto3": sdk, "botocore": Mock(), "botocore.config": config}
        ):
            aws.fetch(self.client, self.opts)
        config.Config.assert_called_once_with(
            connect_timeout=5,
            read_timeout=15,
            retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True,
        )
        ec2.describe_security_groups.assert_called_once_with(
            GroupIds=[self.opts["group_id"]]
        )
        ec2.close.assert_called_once_with()

    def test_missing_sdk(self):
        with (
            patch.dict("sys.modules", {"boto3": None}),
            self.assertRaisesRegex(ValueError, "boto3"),
        ):
            aws.fetch(self.client, self.opts)
