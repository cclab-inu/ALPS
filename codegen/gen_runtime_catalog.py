#!/usr/bin/env python3
"""Emit the compact catalog the runtime verifiers ship with.

The build-time catalog is 3.5 MB, which is far too heavy to bundle into a
function package.  At runtime the API action is recoverable from the SDK
operation name by convention (aws-sdk v2 `putItem` -> `PutItem`, v3
`PutItemCommand` -> `PutItem`), so only the parts that cannot be derived need
to travel with the function: the IAM prefix per service, the resource
parameters, and the ARN / resource-name templates.
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = HERE.parent / "catalog"
RUNTIME = HERE.parent / "runtime"


def main() -> int:
    aws = json.loads((CATALOG / "aws.json").read_text())
    gcp = json.loads((CATALOG / "gcp.json").read_text())
    azure = json.loads((CATALOG / "azure.json").read_text())

    doc = {
        "version": 1,
        "aws": {
            "iam_prefix": {s: b["iam_prefix"] for s, b in aws["services"].items()},
            "resources": {
                s: b["resource"]
                for s, b in aws["services"].items()
                if b["scoped"]
            },
            "client_aliases": aws["sdk_client_aliases"],
        },
        "gcp": {
            "resource_template": {
                s: b["resource_template"] for s, b in gcp["services"].items()
            }
        },
        "azure": {
            "resource_template": {
                s: b["resource_template"] for s, b in azure["services"].items()
            }
        },
    }
    out = RUNTIME / "catalog.runtime.json"
    out.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(f"[written] {out} ({out.stat().st_size / 1024:.0f} KB, "
          f"{len(doc['aws']['iam_prefix'])} AWS prefixes, "
          f"{len(doc['aws']['resources'])} resource-scoped services)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
