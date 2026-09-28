#!/usr/bin/env python3
"""Generate the per-language CodeQL catalog libraries used by the ALPS queries.

One JSON catalog per vendor is the single source of truth; this emits a
`AlpsCatalog.qll` for each of javascript / python / go.  Mapping tables are
encoded as newline-free `|`-separated rows and split back apart inside QL,
which keeps a 14k-action table to one string comparison per row and compiles
an order of magnitude faster than an equivalent multi-column disjunction.
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = HERE.parent / "catalog"
QUERIES = HERE.parent / "queries"

LANGS = ("javascript", "python", "go")

# aws-sdk-js-v3 package suffix -> catalog service key, where they differ.
V3_PACKAGE_ALIASES = {
    "sfn": "stepfunctions",
    "cloudwatch-logs": "cloudwatchlogs",
    "cloudwatch-events": "cloudwatchevents",
    "eventbridge": "eventbridge",
    "api-gateway-management-api": "apigatewaymanagementapi",
    "cognito-identity-provider": "cognitoidentityserviceprovider",
    "cognito-identity": "cognitoidentity",
    "elastic-load-balancing-v2": "elbv2",
    "elastic-load-balancing": "elb",
    "rds-data": "rdsdataservice",
    "secrets-manager": "secretsmanager",
    "timestream-write": "timestreamwrite",
    "timestream-query": "timestreamquery",
    "sagemaker-runtime": "sagemakerruntime",
    "bedrock-runtime": "bedrockruntime",
    "iot-data-plane": "iotdata",
    "dynamodb-streams": "dynamodbstreams",
    "opensearch": "opensearch",
    "scheduler": "eventbridgescheduler",
}

V3_EXTRA_MODULES = {
    "@aws-sdk/lib-dynamodb": "dynamodb",
    "@aws-sdk/lib-storage": "s3",
    "@aws-sdk/s3-request-presigner": "s3",
    "@aws-sdk/client-sfn": "stepfunctions",
}


def esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def rows_predicate(name: str, rows: list[str], arity: int, doc: str) -> str:
    """Emit `predicate name(string c0, ..., string cN)` backed by packed rows."""
    cols = ", ".join(f"string c{i}" for i in range(arity))
    binds = " and\n    ".join(f'c{i} = row.splitAt("|", {i})' for i in range(arity))
    if not rows:
        return (
            f"/** {doc} (empty) */\n"
            f"predicate {name}({cols}) {{ none() }}\n\n"
        )
    body = "\n  or\n".join(f'  row = "{esc(r)}"' for r in sorted(set(rows)))
    return (
        f"/** {doc} */\n"
        f"private predicate {name}Row(string row) {{\n{body}\n}}\n\n"
        f"predicate {name}({cols}) {{\n"
        f"  exists(string row | {name}Row(row) |\n    {binds}\n  )\n}}\n\n"
    )


def gen_aws(aws: dict, lang: str) -> str:
    action_rows: list[str] = []
    param_rows: list[str] = []
    prefix_rows: list[str] = []
    arn_rows: list[str] = []
    kind_rows: list[str] = []

    for svc, body in aws["services"].items():
        prefix_rows.append(f"{svc}|{body['iam_prefix']}")
        res = body["resource"]
        arn_rows.append(f"{svc}|{res['arn']}")
        kind_rows.append(f"{svc}|{res['kind']}")
        for order, param in enumerate(res["params"]):
            param_rows.append(f"{svc}|{param}|{order}")
        for action, names in body["actions"].items():
            for m in names[lang]:
                action_rows.append(f"{m}|{svc}|{action}")

    selector_rows: list[str] = []
    for svc, per_lang in aws.get("selectors", {}).items():
        for method, params in per_lang.get(lang, {}).items():
            for param, idx in params.items():
                selector_rows.append(f"{method}|{svc}|{param}|{idx}")

    ctor_rows = [f"{c}|{s}" for c, s in aws["sdk_client_aliases"].items()]
    v3_rows = []
    for svc in aws["services"]:
        v3_rows.append(f"@aws-sdk/client-{svc}|{svc}")
    for pkg, svc in V3_PACKAGE_ALIASES.items():
        if svc in aws["services"]:
            v3_rows.append(f"@aws-sdk/client-{pkg}|{svc}")
    # Higher-level v3 wrappers that do not follow the `client-<service>` name.
    for mod, svc in V3_EXTRA_MODULES.items():
        v3_rows.append(f"{mod}|{svc}")
    # aws-sdk-js-v3 hyphenates package names that the SDK v2 client name (which
    # is where the catalog keys come from) writes as one word, so
    # `@aws-sdk/client-transcribe` has to reach `transcribeservice`.  Match on
    # the de-hyphenated suffix, and on the catalog key with any trailing
    # `service` / `client` dropped.
    for svc in aws["services"]:
        bare = svc.removesuffix("service").removesuffix("client")
        if bare and bare != svc:
            v3_rows.append(f"@aws-sdk/client-{bare}|{svc}")
        hyphenless = svc.replace("-", "")
        if hyphenless != svc:
            v3_rows.append(f"@aws-sdk/client-{hyphenless}|{svc}")

    out = rows_predicate(
        "awsAction", action_rows, 3,
        f"SDK method name -> (catalog service, API action) for {lang}. "
        f"{len(set(action_rows))} entries recovered from the AWS SDK surface.",
    )
    out += rows_predicate("awsResourceParam", param_rows, 3,
                          "Request parameter names carrying a resource identifier, in ARN order.")
    out += rows_predicate("awsIamPrefix", prefix_rows, 2,
                          "Catalog service key -> real IAM service prefix (stepfunctions -> states, ...).")
    out += rows_predicate("awsArnTemplate", arn_rows, 2, "ARN template per catalog service.")
    out += rows_predicate("awsResourceKind", kind_rows, 2, "Resource kind per catalog service.")
    out += rows_predicate("awsSelector", selector_rows, 4,
                          "Resource-API selector method -> (service, request param, arg index).")
    if lang == "javascript":
        out += rows_predicate("awsClientCtor", ctor_rows, 2,
                              "aws-sdk v2 constructor / v3 client class -> catalog service.")
        out += rows_predicate("awsV3Module", v3_rows, 2,
                              "aws-sdk v3 client package -> catalog service.")
    return out


def gen_chain_vendor(data: dict, lang: str) -> str:
    """GCP / Azure: fluent SDKs, resource comes from selector calls in the receiver chain."""
    vendor = data["vendor"]
    cap = vendor.capitalize()
    module_rows = [f"{mod}|{svc}" for mod, svc in data["modules"].get(lang, {}).items()]
    method_rows: list[str] = []
    selector_rows: list[str] = []
    template_rows: list[str] = []

    for svc, body in data["services"].items():
        template_rows.append(f"{svc}|{body['resource_template']}")
        for rule in body["methods"]:
            for m in rule.get(lang, []):
                method_rows.append(f"{m}|{svc}|{rule['permission']}")
        for role, per_lang in body.get("selectors", {}).items():
            spec = per_lang.get(lang, [])
            # A list means "resource id is argument 0"; a dict gives explicit indices.
            items = spec.items() if isinstance(spec, dict) else ((m, 0) for m in spec)
            for m, idx in items:
                selector_rows.append(f"{m}|{svc}|{role}|{idx}")

    param_rows: list[str] = []
    argpos_rows: list[str] = []
    for svc, body in data["services"].items():
        for role, names in body.get("request_params", {}).items():
            for name in names:
                param_rows.append(f"{svc}|{name}|{role}")
        for rule in body["methods"]:
            for m in rule.get(lang, []):
                for role, idx in rule.get("args", {}).get(lang, {}).items():
                    argpos_rows.append(f"{m}|{svc}|{role}|{idx}")

    # `from google.cloud import storage` reaches the API graph as
    # moduleImport("google.cloud").getMember("storage"), so publish the split.
    split_rows = [
        f"{mod}|{mod.rsplit('.', 1)[0]}|{mod.rsplit('.', 1)[1]}"
        for mod in data["modules"].get(lang, {})
        if "." in mod
    ]

    out = rows_predicate(f"{vendor}Module", module_rows, 2,
                         f"{cap} SDK module path -> service key ({lang}).")
    out += rows_predicate(f"{vendor}ModuleSplit", split_rows, 3,
                          f"{cap} module path -> (parent package, member) ({lang}).")
    out += rows_predicate(f"{vendor}Method", method_rows, 3,
                          f"{cap} SDK method -> (service, permission) ({lang}).")
    out += rows_predicate(f"{vendor}Selector", selector_rows, 4,
                          f"{cap} receiver-chain selector -> (service, resource role, arg index) ({lang}).")
    out += rows_predicate(f"{vendor}ResourceTemplate", template_rows, 2,
                          f"{cap} resource-name template per service.")
    out += rows_predicate(f"{vendor}RequestParam", param_rows, 3,
                          f"{cap} request-object parameter -> (service, resource role) ({lang}).")
    out += rows_predicate(f"{vendor}ArgPosition", argpos_rows, 4,
                          f"{cap} positional resource argument -> (service, role, index) ({lang}).")
    return out


def main() -> int:
    aws = json.loads((CATALOG / "aws.json").read_text())
    gcp = json.loads((CATALOG / "gcp.json").read_text())
    azure = json.loads((CATALOG / "azure.json").read_text())

    for lang in LANGS:
        target = QUERIES / lang
        target.mkdir(parents=True, exist_ok=True)
        header = (
            "/**\n"
            " * ALPS permission catalog -- GENERATED FILE, DO NOT EDIT.\n"
            f" * Language: {lang}\n"
            " * Regenerate with: python3 alps_plus/codegen/gen_ql.py\n"
            " */\n\n"
        )
        body = gen_aws(aws, lang) + gen_chain_vendor(gcp, lang) + gen_chain_vendor(azure, lang)
        path = target / "AlpsCatalog.qll"
        path.write_text(header + body)
        lines = (header + body).count("\n")
        print(f"[{lang}] {path.relative_to(HERE.parent.parent)}  ({lines} lines, {path.stat().st_size/1e6:.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
