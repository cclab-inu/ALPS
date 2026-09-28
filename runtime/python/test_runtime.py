"""Tests for the Python runtime verifier."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from alps_runtime import (  # noqa: E402
    AlpsPermissionDenied,
    Catalog,
    Verifier,
    expand_template,
    glob_match,
    normalise_resource,
)

RUNTIME_CATALOG = json.loads(
    (Path(__file__).resolve().parent.parent / "catalog.runtime.json").read_text()
)

ALLOWLIST = {
    "version": 1,
    "vendor": "aws",
    "entries": [
        {
            "permission": "dynamodb:PutItem",
            "resource": "arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders",
            "resource_template": "arn:aws:dynamodb:ap-northeast-2:123456789012:table/${env:ORDER_TABLE}",
            "service": "dynamodb",
        },
        {
            "permission": "s3:PutObject",
            "resource": "arn:aws:s3:::alps-archive-prod/archive/*.json",
            "resource_template": "arn:aws:s3:::${env:ARCHIVE_BUCKET}/archive/*.json",
            "service": "s3",
        },
    ],
}
BASE_ENV = {"ORDER_TABLE": "prod-Orders", "ARCHIVE_BUCKET": "alps-archive-prod"}
ORDERS = "arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders"


class TestMatching(unittest.TestCase):
    def test_glob(self):
        self.assertTrue(glob_match("*", "anything"))
        self.assertTrue(glob_match("arn:aws:s3:::b/a/*.json", "arn:aws:s3:::b/a/1.json"))
        self.assertFalse(glob_match("arn:aws:s3:::b/a/*.json", "arn:aws:s3:::b/a/1.txt"))
        self.assertFalse(glob_match("arn:aws:s3:::b/x", "arn:aws:s3:::b/y"))

    def test_expand(self):
        self.assertEqual(expand_template("t/${env:A}", {"A": "v"}), "t/v")
        self.assertIsNone(expand_template("t/${env:A}", {}))


class TestDecisions(unittest.TestCase):
    def verifier(self, env=None, **kw):
        return Verifier(allowlist=ALLOWLIST, env=dict(env or BASE_ENV), **kw)

    def test_allowlisted(self):
        self.assertTrue(self.verifier().check("dynamodb:PutItem", ORDERS).allowed)

    def test_other_resource_denied(self):
        v = self.verifier()
        with self.assertRaises(AlpsPermissionDenied):
            v.check("dynamodb:PutItem", ORDERS.replace("prod-Orders", "prod-Customers"))
        self.assertEqual(v.violations[0]["reason"], "resource-not-allowed")

    def test_unused_action_denied(self):
        v = self.verifier()
        with self.assertRaises(AlpsPermissionDenied):
            v.check("dynamodb:DeleteTable", ORDERS)
        self.assertEqual(v.violations[0]["reason"], "permission-not-allowed")

    def test_monitor_mode(self):
        seen = []
        v = self.verifier(mode="monitor", on_violation=seen.append)
        d = v.check("s3:DeleteObject", "arn:aws:s3:::alps-archive-prod/archive/1.json")
        self.assertFalse(d.allowed)
        self.assertEqual(len(seen), 1)

    def test_key_wildcard(self):
        v = self.verifier()
        self.assertTrue(
            v.check("s3:PutObject", "arn:aws:s3:::alps-archive-prod/archive/42.json").allowed
        )
        with self.assertRaises(AlpsPermissionDenied):
            v.check("s3:PutObject", "arn:aws:s3:::other-bucket/archive/42.json")


class TestConfigurationChange(unittest.TestCase):
    """The allowlist follows a post-deployment config change."""

    def test_env_change_repoints_allowlist(self):
        env = dict(BASE_ENV)
        v = Verifier(allowlist=ALLOWLIST, env=env, refresh_ms=0)
        self.assertTrue(v.check("dynamodb:PutItem", ORDERS).allowed)

        env["ORDER_TABLE"] = "prod-Orders-v2"
        self.assertTrue(v.check("dynamodb:PutItem", ORDERS + "-v2").allowed)
        with self.assertRaises(AlpsPermissionDenied):
            v.check("dynamodb:PutItem", ORDERS)

    def test_unset_variable_falls_back(self):
        v = Verifier(allowlist=ALLOWLIST, env={})
        self.assertTrue(v.check("dynamodb:PutItem", ORDERS).allowed)


class TestCatalog(unittest.TestCase):
    def catalog(self):
        return Catalog(
            catalog=RUNTIME_CATALOG, account_id="123456789012", region="ap-northeast-2"
        )

    def test_action_and_prefix(self):
        c = self.catalog()
        self.assertEqual(c.action_for("putItem"), "PutItem")
        self.assertEqual(c.action_for("PutItemCommand"), "PutItem")
        self.assertEqual(c.iam_prefix_for("stepfunctions"), "states")
        self.assertEqual(c.iam_prefix_for("cloudwatchlogs"), "logs")

    def test_resource_construction(self):
        c = self.catalog()
        self.assertEqual(c.resource_for("dynamodb", {"TableName": "prod-Orders"}), ORDERS)
        self.assertEqual(
            c.resource_for("s3", {"Bucket": "b", "Key": "archive/1.json"}),
            "arn:aws:s3:::b/archive/1.json",
        )
        self.assertEqual(
            c.resource_for(
                "sqs",
                {"QueueUrl": "https://sqs.ap-northeast-2.amazonaws.com/123456789012/archive-queue"},
            ),
            "arn:aws:sqs:ap-northeast-2:123456789012:archive-queue",
        )
        self.assertEqual(normalise_resource("arn:aws:sns:r:a:t", "aws"), "arn:aws:sns:r:a:t")

    def test_vendor_resources(self):
        c = Catalog(catalog=RUNTIME_CATALOG, context={"project": "p"})
        self.assertEqual(
            c.resource_for_vendor("gcp", "storage", {"bucket": "b", "object": "o.json"}),
            "projects/_/buckets/b/objects/o.json",
        )
        self.assertTrue(
            c.resource_for_vendor("azure", "storage-blob", {"container": "c", "blob": "b"})
            .endswith("containers/c/blobs/b")
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
