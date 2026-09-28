#!/usr/bin/env python3
"""Turn raw ALPS extraction rows into a vendor-native least-privilege policy
and the runtime allowlist the in-function verifier enforces.

A single API call can contribute several rows -- `s3.putObject` yields one row
for `Bucket` and one for `Key` -- so rows are first regrouped by call site and
then folded into one resource identifier using the vendor's resource template.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from envresolve.resolver import EnvironmentModel, has_marker, resolve_token

CATALOG = Path(__file__).resolve().parent.parent / "catalog"
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

COLUMNS = [
    "vendor", "service", "permission", "resourceParam", "resource", "origin",
    "kind", "confidence", "func", "callLoc", "srcLoc",
]


@dataclass
class Requirement:
    """One (permission, resource) requirement at one call site."""

    vendor: str
    service: str
    permission: str
    resource: str
    resource_template: str
    kind: str
    confidence: str
    function: str
    call_location: str
    origin: str
    params: dict[str, str] = field(default_factory=dict)
    unresolved_env: list[str] = field(default_factory=list)

    def key(self) -> tuple[str, str]:
        return (self.permission, self.resource)


def load_rows(csv_path: Path) -> list[dict[str, str]]:
    import csv as _csv

    with csv_path.open(newline="", encoding="utf-8") as f:
        return [dict(r) for r in _csv.DictReader(f)]


def _templates() -> tuple[dict, dict, dict]:
    aws = json.loads((CATALOG / "aws.json").read_text())
    gcp = json.loads((CATALOG / "gcp.json").read_text())
    azure = json.loads((CATALOG / "azure.json").read_text())
    return aws, gcp, azure


SQS_URL = re.compile(r"^https?://sqs\.([\w-]+)\.amazonaws\.com/(\d+)/(.+)$")


def normalise_resource(value: str, vendor: str) -> str | None:
    """Return the resource identifier when a parameter already carries one.

    Deployment configuration usually hands the function a *fully qualified*
    identifier -- an SNS topic ARN, an SQS queue URL, a GCP relative resource
    name -- rather than the bare name the ARN template expects.  Rebuilding a
    template around such a value would widen the scope to a wildcard, so it is
    used verbatim (with the SQS URL rewritten into its ARN form).
    """
    if vendor == "aws":
        if value.startswith("arn:"):
            return value
        m = SQS_URL.match(value)
        if m:
            region, account, queue = m.groups()
            return f"arn:aws:sqs:{region}:{account}:{queue}"
    elif vendor == "gcp":
        if value.startswith("projects/") or value.startswith("//"):
            return value
    elif vendor == "azure":
        if value.startswith("/subscriptions/"):
            return value
    return None


GCP_PROJECT = re.compile(r"projects/([a-z0-9][a-z0-9-]{4,})")
AZ_ACCOUNT_NAME = re.compile(r"AccountName=([A-Za-z0-9]+)")
AZ_COSMOS_ACCOUNT = re.compile(r"AccountEndpoint=https://([A-Za-z0-9-]+)\.documents\.azure\.com")
AZ_VAULT = re.compile(r"https://([A-Za-z0-9-]+)\.vault\.azure\.net")
AZ_SB_NAMESPACE = re.compile(r"sb://([A-Za-z0-9-]+)\.servicebus\.windows\.net")
AZ_SUBSCRIPTION = re.compile(r"/subscriptions/([0-9a-fA-F-]{8,})")


def deployment_context(env: EnvironmentModel, vendor: str, account: str, region: str) -> dict:
    """Non-resource placeholders (account, project, subscription) for the templates.

    These are never present in the source; they come from the deployment
    artifacts -- the GCP function's own resource name, an Azure connection
    string -- which the environment resolver already parses for its values.
    """
    ctx: dict[str, str] = dict(env.context)
    if vendor == "aws":
        ctx["account"] = account
        ctx["region"] = region
        return ctx

    blob = "\n".join(env.globals.values())
    if vendor == "gcp":
        if "project" not in ctx:
            m = GCP_PROJECT.search(blob)
            if m:
                ctx["project"] = m.group(1)
    elif vendor == "azure":
        for pattern, key in (
            (AZ_ACCOUNT_NAME, "account"),
            (AZ_SUBSCRIPTION, "sub"),
        ):
            m = pattern.search(blob)
            if m:
                ctx[key] = m.group(1)
        m = AZ_VAULT.search(blob)
        if m:
            ctx["vault"] = m.group(1)
        m = AZ_SB_NAMESPACE.search(blob)
        if m:
            ctx["namespace"] = m.group(1)
        m = AZ_COSMOS_ACCOUNT.search(blob)
        if m:
            ctx["account"] = ctx.get("account", m.group(1))
            ctx["cosmos_account"] = m.group(1)
    return ctx


def _fill(template: str, params: dict[str, str], ctx: dict[str, str]) -> str:
    known = dict(ctx)
    known.update(params)  # a resource identifier always wins over deployment context

    def sub(m: re.Match) -> str:
        return known.get(m.group(1), "*")

    filled = PLACEHOLDER.sub(sub, template)
    # An unused trailing path segment collapses to a plain wildcard suffix.
    return re.sub(r"/\*$", "/*", filled)


def build_requirements(
    rows: list[dict[str, str]],
    env: EnvironmentModel,
    *,
    account: str = "*",
    region: str = "*",
) -> list[Requirement]:
    aws, gcp, azure = _templates()
    contexts = {
        v: deployment_context(env, v, account, region) for v in ("aws", "gcp", "azure")
    }
    by_site: dict[tuple, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        by_site[(row["callLoc"], row["permission"], row["service"], row["vendor"])].append(row)

    out: list[Requirement] = []
    for (call_loc, permission, service, vendor), group in sorted(by_site.items()):
        params: dict[str, str] = {}
        raw_params: dict[str, str] = {}
        unresolved: list[str] = []
        origins: set[str] = set()
        for row in group:
            if row["resourceParam"] == "-":
                origins.add(row["origin"])
                continue
            value, missing = resolve_token(row["resource"], env, row.get("func"))
            params[row["resourceParam"]] = value
            raw_params[row["resourceParam"]] = row["resource"]
            unresolved.extend(missing)
            origins.add(row["origin"])

        if vendor == "aws":
            svc = aws["services"].get(service, {})
            template = svc.get("resource", {}).get("arn", "*")
        elif vendor == "gcp":
            template = gcp["services"].get(service, {}).get("resource_template", "*")
            # GCP templates are keyed by role name, which is what resourceParam holds.
        else:
            template = azure["services"].get(service, {}).get("resource_template", "*")

        # A parameter that already holds a fully-qualified identifier wins over
        # the template, which would otherwise wildcard the parts it cannot fill.
        qualified = [
            q for v in params.values() if (q := normalise_resource(v, vendor)) is not None
        ]
        if qualified and len(params) == 1:
            resource = qualified[0]
            resource_template = next(iter(raw_params.values()))
        elif params:
            resource = _fill(template, params, contexts[vendor])
            resource_template = _fill(template, raw_params, contexts[vendor])
        else:
            resource = "*"
            resource_template = "*"

        out.append(
            Requirement(
                vendor=vendor,
                service=service,
                permission=permission,
                resource=resource,
                resource_template=resource_template,
                kind=group[0]["kind"],
                confidence=group[0]["confidence"],
                function=group[0]["func"],
                call_location=call_loc,
                origin=",".join(sorted(origins)),
                params=params,
                unresolved_env=sorted(set(unresolved)),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Vendor-native policy documents
# ---------------------------------------------------------------------------
def to_aws_policy(reqs: list[Requirement]) -> dict:
    grouped: dict[str, set[str]] = defaultdict(set)
    for r in reqs:
        if r.vendor != "aws":
            continue
        grouped[r.resource].add(r.permission)
    statements = [
        {"Effect": "Allow", "Action": sorted(actions), "Resource": resource}
        for resource, actions in sorted(grouped.items())
    ]
    return {"Version": "2012-10-17", "Statement": statements}


def to_gcp_policy(reqs: list[Requirement]) -> dict:
    permissions = sorted({r.permission for r in reqs if r.vendor == "gcp"})
    bindings = [
        {
            "title": "alps-least-privilege",
            "description": "Custom role synthesised by ALPS from static analysis",
            "stage": "GA",
            "includedPermissions": permissions,
        }
    ]
    resources = sorted({r.resource for r in reqs if r.vendor == "gcp" and r.resource != "*"})
    return {"customRole": bindings[0], "scopedResources": resources}


def to_azure_role(reqs: list[Requirement]) -> dict:
    actions = sorted({r.permission for r in reqs if r.vendor == "azure"})
    data_actions = [a for a in actions if "/blobs/" in a or "/messages/" in a or "/items/" in a
                    or "/entities/" in a or "/secrets/" in a or "/keys/" in a or "/documents/" in a]
    control_actions = [a for a in actions if a not in data_actions]
    scopes = sorted({r.resource for r in reqs if r.vendor == "azure" and r.resource != "*"})
    return {
        "Name": "alps-least-privilege",
        "IsCustom": True,
        "Description": "Custom role synthesised by ALPS from static analysis",
        "Actions": control_actions,
        "NotActions": [],
        "DataActions": data_actions,
        "NotDataActions": [],
        "AssignableScopes": scopes or ["/"],
    }


def to_policy(reqs: list[Requirement], vendor: str) -> dict:
    return {"aws": to_aws_policy, "gcp": to_gcp_policy, "azure": to_azure_role}[vendor](reqs)


# ---------------------------------------------------------------------------
# Runtime allowlist
# ---------------------------------------------------------------------------
def to_allowlist(reqs: list[Requirement], vendor: str, env: EnvironmentModel,
                 deployment: dict | None = None) -> dict:
    """The artifact the in-function verifier loads.

    `deployment` is the account / region / project the resources were resolved
    against. It is recorded so that instrumentation builds the runtime catalog
    from the same values: a verifier that fills an ARN with `*` for the account
    cannot match an allowlist entry that names it, and denies the function's own
    legitimate calls.
    """
    entries = []
    seen = set()
    for r in reqs:
        k = (r.permission, r.resource, r.function)
        if k in seen:
            continue
        seen.add(k)
        entries.append(
            {
                "permission": r.permission,
                "resource": r.resource,
                "resource_template": r.resource_template,
                "service": r.service,
                "kind": r.kind,
                "function": r.function,
                "confidence": r.confidence,
                "origin": r.origin,
                "resolved": not has_marker(r.resource),
                "unresolved_env": r.unresolved_env,
                "call_location": r.call_location,
            }
        )
    return {
        "version": 1,
        "vendor": vendor,
        "generated_by": "ALPS",
        "environment_resolved": sorted(env.known()),
        "deployment": {k: v for k, v in (deployment or {}).items() if v and v != "*"},
        "entries": sorted(entries, key=lambda e: (e["permission"], e["resource"])),
    }


def resolution_stats(rows: list[dict[str, str]], env: EnvironmentModel) -> dict:
    """How many env-derived resources became concrete."""
    env_rows = [r for r in rows if has_marker(r["resource"])]
    resolved = 0
    missing: set[str] = set()
    for r in env_rows:
        _, unresolved = resolve_token(r["resource"], env, r.get("func"))
        if unresolved:
            missing.update(unresolved)
        else:
            resolved += 1
    return {
        "rows_total": len(rows),
        "rows_with_env_marker": len(env_rows),
        "rows_env_resolved": resolved,
        "resolution_rate": round(resolved / len(env_rows), 4) if env_rows else 1.0,
        "unresolved_variables": sorted(missing),
    }
