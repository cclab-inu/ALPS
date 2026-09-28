"""Tests for the fluent-SDK proxy, Python.

GCP and Azure SDKs expose no request hook, so selector calls are recorded on
the way down the receiver chain and the operation is checked with the resource
they name.  A stand-in SDK is used so the test asserts the proxy's behaviour
rather than a vendor's client construction.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from alps_hooks import _Fluent, _permission_for, _resource_for  # noqa: E402
from alps_runtime import Catalog, Verifier  # noqa: E402

RUNTIME_CATALOG = json.loads((HERE.parent / "catalog.runtime.json").read_text())

ALLOWLIST = {
    "version": 1,
    "vendor": "gcp",
    "entries": [
        {
            "permission": "storage.objects.create",
            "resource": "projects/_/buckets/alps-raw-prod/objects/incoming/*.json",
            "resource_template": "projects/_/buckets/${env:RAW_BUCKET}/objects/incoming/*.json",
            "service": "storage",
        },
        {
            "permission": "storage.objects.get",
            "resource": "projects/_/buckets/alps-reference-data/objects/lookup.csv",
            "resource_template": "projects/_/buckets/alps-reference-data/objects/lookup.csv",
            "service": "storage",
        },
    ],
}
ENV = {"RAW_BUCKET": "alps-raw-prod"}

METHOD_MAP = {
    "storage": [
        "storage.objects.create",
        "storage.objects.get",
        "storage.objects.delete",
    ]
}


class FakeBlob:
    def __init__(self, bucket, key):
        self.bucket, self.key = bucket, key

    def upload_from_string(self, body):
        return "uploaded"

    def download_as_bytes(self):
        return b"downloaded"

    def delete(self):
        return "deleted"


class FakeBucket:
    def __init__(self, name):
        self.name = name

    def blob(self, key):
        return FakeBlob(self.name, key)


class FakeStorageClient:
    def bucket(self, name):
        return FakeBucket(name)


def make_client(env, mode="enforce"):
    verifier = Verifier(allowlist=ALLOWLIST, env=env, mode=mode,
                        on_violation=lambda d: None, refresh_ms=0)
    catalog = Catalog(catalog=RUNTIME_CATALOG)
    table = {
        "upload_from_string": "storage.objects.create",
        "download_as_bytes": "storage.objects.get",
        "delete": "storage.objects.delete",
    }
    ctx = {
        "verifier": verifier,
        "vendor": "gcp",
        "service": "storage",
        "permission_for": lambda service, method: table.get(method),
        "resource_for": _resource_for(catalog, "gcp"),
    }
    return _Fluent(FakeStorageClient(), ctx), verifier


class TestFluentProxy(unittest.TestCase):
    def test_allowed_operation(self):
        client, verifier = make_client(dict(ENV))
        out = client.bucket("alps-raw-prod").blob("incoming/1.json").upload_from_string("{}")
        self.assertEqual(out, "uploaded")
        self.assertEqual(verifier.violations, [])

    def test_other_bucket_blocked(self):
        client, verifier = make_client(dict(ENV), mode="monitor")
        client.bucket("attacker-bucket").blob("incoming/1.json").upload_from_string("{}")
        self.assertEqual(len(verifier.violations), 1)
        self.assertEqual(verifier.violations[0]["permission"], "storage.objects.create")
        self.assertEqual(verifier.violations[0]["reason"], "resource-not-allowed")

    def test_object_outside_key_pattern_blocked(self):
        client, verifier = make_client(dict(ENV), mode="monitor")
        client.bucket("alps-raw-prod").blob("etc/passwd").upload_from_string("x")
        self.assertEqual(len(verifier.violations), 1)

    def test_unused_operation_blocked(self):
        client, verifier = make_client(dict(ENV), mode="monitor")
        client.bucket("alps-raw-prod").blob("incoming/1.json").delete()
        self.assertEqual(verifier.violations[0]["permission"], "storage.objects.delete")
        self.assertEqual(verifier.violations[0]["reason"], "permission-not-allowed")

    def test_allowlisted_read_passes(self):
        client, verifier = make_client(dict(ENV), mode="monitor")
        out = client.bucket("alps-reference-data").blob("lookup.csv").download_as_bytes()
        self.assertEqual(out, b"downloaded")
        self.assertEqual(verifier.violations, [])

    def test_config_change_repoints_allowlist(self):
        env = dict(ENV)
        client, verifier = make_client(env, mode="monitor")
        env["RAW_BUCKET"] = "alps-raw-prod-v2"
        client.bucket("alps-raw-prod-v2").blob("incoming/1.json").upload_from_string("{}")
        self.assertEqual(verifier.violations, [], "the newly configured bucket must be allowed")
        client.bucket("alps-raw-prod").blob("incoming/1.json").upload_from_string("{}")
        self.assertEqual(len(verifier.violations), 1, "the previous bucket must now be denied")

    def test_permission_resolution_by_verb(self):
        resolve = _permission_for(METHOD_MAP)
        self.assertEqual(resolve("storage", "create"), "storage.objects.create")
        self.assertEqual(resolve("storage", "delete"), "storage.objects.delete")
        self.assertIsNone(resolve("storage", "unrelated"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
