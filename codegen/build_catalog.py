#!/usr/bin/env python3
"""Build the unified ALPS permission catalog.

Merges the AWS action table recovered from the legacy `queries/js.ql` with the
curated resource-scoping metadata, and derives the SDK method name each of the
three supported languages actually uses for a given API action:

  JavaScript  aws-sdk v2 camelCase method  + aws-sdk v3 `<Action>Command`
  Python      boto3 `xform_name` snake_case
  Go          aws-sdk-go-v2 PascalCase (identical to the action)

The GCP and Azure catalogs are authored directly (their SDKs are fluent rather
than request-shaped, so method names are not derivable from the permission).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = HERE.parent / "catalog"

# botocore.xform_name, reproduced so the catalog matches boto3 exactly.
_FIRST_CAP = re.compile("(.)([A-Z][a-z]+)")
_END_CAP = re.compile("([a-z0-9])([A-Z])")
_NUMBER_CAP = re.compile("([a-z])([0-9]+)")


def xform_name(name: str, sep: str = "_") -> str:
    if sep in name:
        return name.lower()
    s1 = _FIRST_CAP.sub(rf"\1{sep}\2", name)
    s2 = _NUMBER_CAP.sub(rf"\1{sep}\2", s1)
    return _END_CAP.sub(rf"\1{sep}\2", s2).lower()


def build_aws() -> dict:
    actions = json.loads((CATALOG / "aws_actions.json").read_text())["services"]
    curated = json.loads((CATALOG / "aws_resources.json").read_text())
    res_meta = curated["services"]
    overrides = {
        k: v for k, v in curated.get("iam_prefix_overrides", {}).items()
        if not k.startswith("_")
    }

    services = {}
    for svc, body in actions.items():
        meta = res_meta.get(svc, {})
        entry = {
            "iam_prefix": meta.get("iam_prefix") or overrides.get(svc, svc),
            "resource": {
                "kind": meta.get("kind", "*"),
                "params": meta.get("params", []),
                "arn": meta.get("arn", "*"),
            },
            "scoped": svc in res_meta,
            "actions": {},
        }
        for js_method, action in body["actions"].items():
            entry["actions"][action] = {
                "javascript": sorted({js_method, action + "Command"}),
                "python": [xform_name(action)],
                "go": [action],
            }
        # Curated names the action itself does not imply (DocumentClient, boto3
        # resource helpers, S3 managed transfers).
        for lang, aliases in curated.get("method_aliases", {}).get(svc, {}).items():
            if lang.startswith("_"):
                continue
            for method, action in aliases.items():
                slot = entry["actions"].setdefault(
                    action, {"javascript": [], "python": [], "go": []}
                )
                if method not in slot[lang]:
                    slot[lang] = sorted(slot[lang] + [method])
        services[svc] = entry

    return {
        "vendor": "aws",
        "permission_style": "service:Action",
        "resource_style": "arn",
        "extraction_model": "named_param",
        "sdk_client_aliases": {
            k: v for k, v in curated["sdk_client_aliases"].items() if not k.startswith("_")
        },
        "sdk_modules": {
            "javascript": ["aws-sdk", "@aws-sdk/client-*"],
            "python": ["boto3", "botocore"],
            "go": ["github.com/aws/aws-sdk-go-v2/service/*", "github.com/aws/aws-sdk-go/service/*"],
        },
        "selectors": {
            k: v for k, v in curated.get("selectors", {}).items() if not k.startswith("_")
        },
        "services": services,
    }


def main() -> int:
    aws = build_aws()
    out = CATALOG / "aws.json"
    out.write_text(json.dumps(aws, indent=1, sort_keys=True) + "\n")

    n_actions = sum(len(s["actions"]) for s in aws["services"].values())
    n_scoped = sum(1 for s in aws["services"].values() if s["scoped"])
    print(f"[aws]   services={len(aws['services'])} actions={n_actions} resource-scoped services={n_scoped}")

    for vendor in ("gcp", "azure"):
        data = json.loads((CATALOG / f"{vendor}.json").read_text())
        rules = sum(len(s["methods"]) for s in data["services"].values())
        print(f"[{vendor}] services={len(data['services'])} permission rules={rules}")
    print(f"[written] {out} ({out.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
