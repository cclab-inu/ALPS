#!/usr/bin/env python3
"""ALPS environment-aware allowlist construction.

Static analysis recovers resource identifiers such as `${env:ORDER_TABLE}`
rather than concrete names, because serverless functions almost always read
their resource identifiers out of the environment.  A runtime allowlist built
from those markers would either over-approximate (allow any table) or fail
closed on every call.

This module recovers the deployment-time value of each environment variable
from the artifacts that actually set it, and substitutes it back into the
extracted resources:

  AWS     serverless.yml, SAM / CloudFormation templates, Terraform
  GCP     gcloud function YAML, `.env.yaml`, Terraform
  Azure   local.settings.json, ARM templates, Terraform

Anything still unresolved after this pass is reported, not silently widened --
the runtime verifier decides whether to fail open or closed per deployment.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ENV_MARKER = re.compile(r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}")

# Serverless Framework variable syntax, which appears *inside* the values a
# `serverless.yml` sets: `${self:service}-${sls:stage}` is an extremely common
# way to name a table, and leaving it unexpanded makes the resource unusable.
SLS_VAR = re.compile(
    r"\$\{(self:|sls:|opt:|env:|aws:|param:)?([A-Za-z0-9_.\-]+)(?:\s*,\s*([^}]*))?\}"
)

# Terraform: environment blocks, matched textually so no HCL parser is needed.
TF_LAMBDA_ENV = re.compile(
    r"resource\s+\"aws_lambda_function\"[^{]*\{(?P<body>.*?)\n\}", re.S
)
TF_GCF_ENV = re.compile(
    r"resource\s+\"google_cloudfunctions2?_function\"[^{]*\{(?P<body>.*?)\n\}", re.S
)
TF_AZ_ENV = re.compile(
    r"resource\s+\"azurerm_[a-z_]*function_app\"[^{]*\{(?P<body>.*?)\n\}", re.S
)
TF_KV = re.compile(r"\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s*=\s*\"([^\"]*)\"")


class SafeLoaderIgnoringTags(yaml.SafeLoader):
    """CloudFormation YAML is full of `!Ref` / `!Sub`; keep them as opaque text."""


def _unknown_tag(loader, tag_suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return f"!{tag_suffix} {node.value}"
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


SafeLoaderIgnoringTags.add_multi_constructor("!", _unknown_tag)


@dataclass
class EnvSource:
    """Where one environment variable value came from."""

    name: str
    value: str
    origin: str  # file path
    scope: str  # "global" | function name


@dataclass
class EnvironmentModel:
    vendor: str
    globals: dict[str, str] = field(default_factory=dict)
    per_function: dict[str, dict[str, str]] = field(default_factory=dict)
    sources: list[EnvSource] = field(default_factory=list)
    # Deployment identifiers that are not environment variables but are needed
    # to build a fully-qualified resource name (GCP project, Azure account...).
    context: dict[str, str] = field(default_factory=dict)

    def lookup(self, name: str, function: str | None = None) -> str | None:
        if function and function in self.per_function:
            if name in self.per_function[function]:
                return self.per_function[function][name]
        return self.globals.get(name)

    def known(self) -> set[str]:
        names = set(self.globals)
        for fn in self.per_function.values():
            names |= set(fn)
        return names


def _load_yaml(path: Path):
    try:
        return yaml.load(path.read_text(encoding="utf-8", errors="replace"), SafeLoaderIgnoringTags)
    except Exception:
        return None


def _stringify(value) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return None


# ---------------------------------------------------------------------------
# Per-vendor extraction
# ---------------------------------------------------------------------------
def _resolve_sls_vars(value: str, doc: dict, stage: str) -> str:
    """Expand Serverless Framework variables against the manifest itself.

    Only the sources that are knowable without deploying are expanded --
    `self:` reads back from the same document, `sls:stage` / `opt:stage` take
    the stage, and a `${x, default}` fallback is used when nothing resolves.
    Anything else is left in place so the caller can see it is unresolved.
    """
    provider = doc.get("provider") or {}

    def lookup(scope: str | None, name: str) -> str | None:
        if scope in ("sls:", "opt:") and name == "stage":
            return stage
        if scope == "param:":
            # Serverless Framework v4 stage parameters:
            #   stages: {<stage>|default: {params: {name: value}}}
            stages = doc.get("stages") or {}
            for key in (stage, "default"):
                block = stages.get(key) if isinstance(stages, dict) else None
                params = (block or {}).get("params") if isinstance(block, dict) else None
                if isinstance(params, dict) and name in params:
                    return _stringify(params[name])
            # v3 layout: params: {<stage>|default: {name: value}}
            legacy = doc.get("params") or {}
            for key in (stage, "default"):
                block = legacy.get(key) if isinstance(legacy, dict) else None
                if isinstance(block, dict) and name in block:
                    return _stringify(block[name])
            return None
        if scope == "aws:" and name == "region":
            return str(provider.get("region", "")) or None
        if scope == "self:" or scope is None:
            node: object = doc
            for part in name.split("."):
                if isinstance(node, dict) and part in node:
                    node = node[part]
                else:
                    return None
            return _stringify(node)
        return None

    def sub(match: re.Match) -> str:
        scope, name, default = match.group(1), match.group(2), match.group(3)
        got = lookup(scope, name)
        if got is not None:
            return got
        if default is not None:
            return default.strip().strip("'\"")
        if scope == "env:":
            # Leave it as an ALPS environment marker for the runtime to resolve.
            return "${env:" + name + "}"
        return match.group(0)

    previous = None
    # `${self:custom.tableName}` can itself expand to another variable.
    for _ in range(4):
        if value == previous:
            break
        previous = value
        value = SLS_VAR.sub(sub, value)
    return value


def _from_serverless(path: Path, model: EnvironmentModel) -> None:
    doc = _load_yaml(path)
    if not isinstance(doc, dict):
        return
    provider = doc.get("provider") or {}
    stage = str(provider.get("stage") or "dev")
    model.context.setdefault("stage", stage)
    if provider.get("region"):
        model.context.setdefault("region", str(provider["region"]))
    for k, v in (provider.get("environment") or {}).items():
        sv = _stringify(v)
        if sv is not None:
            sv = _resolve_sls_vars(sv, doc, stage)
            model.globals[k] = sv
            model.sources.append(EnvSource(k, sv, str(path), "global"))
    for fname, fbody in (doc.get("functions") or {}).items():
        if not isinstance(fbody, dict):
            continue
        env = fbody.get("environment") or {}
        for k, v in env.items():
            sv = _stringify(v)
            if sv is not None:
                sv = _resolve_sls_vars(sv, doc, stage)
                model.per_function.setdefault(fname, {})[k] = sv
                model.sources.append(EnvSource(k, sv, str(path), fname))
        # `handler: src/handler.createOrder` -- also key the entry by the
        # source-level function name so extraction results can be matched.
        handler = fbody.get("handler")
        if isinstance(handler, str) and "." in handler:
            alias = handler.rsplit(".", 1)[1]
            if env:
                model.per_function.setdefault(alias, {}).update(
                    model.per_function.get(fname, {})
                )


def _from_cfn(path: Path, model: EnvironmentModel) -> None:
    doc = _load_yaml(path)
    if not isinstance(doc, dict):
        return
    glob = (((doc.get("Globals") or {}).get("Function") or {}).get("Environment") or {}).get(
        "Variables"
    ) or {}
    for k, v in glob.items():
        sv = _stringify(v)
        if sv is not None:
            model.globals[k] = sv
            model.sources.append(EnvSource(k, sv, str(path), "global"))
    for name, res in (doc.get("Resources") or {}).items():
        if not isinstance(res, dict):
            continue
        if res.get("Type") not in ("AWS::Serverless::Function", "AWS::Lambda::Function"):
            continue
        variables = ((res.get("Properties") or {}).get("Environment") or {}).get("Variables") or {}
        for k, v in variables.items():
            sv = _stringify(v)
            if sv is not None:
                model.per_function.setdefault(name, {})[k] = sv
                model.sources.append(EnvSource(k, sv, str(path), name))


def _from_gcp_yaml(path: Path, model: EnvironmentModel) -> None:
    doc = _load_yaml(path)
    if not isinstance(doc, dict):
        return
    entry = doc.get("entryPoint")
    name = doc.get("name")
    if isinstance(name, str):
        parts = name.split("/")
        if len(parts) > 1 and parts[0] == "projects":
            model.context["project"] = parts[1]
        if "locations" in parts:
            model.context["location"] = parts[parts.index("locations") + 1]
    env = ((doc.get("serviceConfig") or {}).get("environmentVariables")) or doc.get(
        "environmentVariables"
    )
    if env is None and all(isinstance(v, (str, int, float, bool)) for v in doc.values()):
        # bare `.env.yaml`: a flat KEY: value mapping
        env = doc
    for k, v in (env or {}).items():
        sv = _stringify(v)
        if sv is None:
            continue
        scope = entry if isinstance(entry, str) else "global"
        if scope == "global":
            model.globals[k] = sv
        else:
            model.per_function.setdefault(scope, {})[k] = sv
            model.globals.setdefault(k, sv)
        model.sources.append(EnvSource(k, sv, str(path), scope))


def _from_azure_settings(path: Path, model: EnvironmentModel) -> None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return
    values = doc.get("Values") if isinstance(doc, dict) else None
    if not isinstance(values, dict):
        return
    for k, v in values.items():
        sv = _stringify(v)
        if sv is not None:
            model.globals[k] = sv
            model.sources.append(EnvSource(k, sv, str(path), "global"))


def _from_arm(path: Path, model: EnvironmentModel) -> None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return
    if not isinstance(doc, dict) or "resources" not in doc:
        return

    def walk(node):
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                settings = props.get("siteConfig", {}).get("appSettings") or props.get(
                    "appSettings"
                )
                if isinstance(settings, list):
                    for item in settings:
                        if isinstance(item, dict) and "name" in item:
                            sv = _stringify(item.get("value"))
                            if sv is not None:
                                model.globals[item["name"]] = sv
                                model.sources.append(
                                    EnvSource(item["name"], sv, str(path), "global")
                                )
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(doc)


def _from_terraform(path: Path, model: EnvironmentModel) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    for pattern in (TF_LAMBDA_ENV, TF_GCF_ENV, TF_AZ_ENV):
        for match in pattern.finditer(text):
            body = match.group("body")
            for block in re.finditer(
                r"(?:environment|environment_variables|app_settings)\s*(?:\{|=\s*\{)(?P<kv>[^}]*)\}",
                body,
                re.S,
            ):
                inner = block.group("kv")
                if "variables" in inner:
                    inner = inner.split("variables", 1)[1]
                for k, v in TF_KV.findall(inner):
                    if k in ("variables",):
                        continue
                    model.globals[k] = v
                    model.sources.append(EnvSource(k, v, str(path), "global"))


def _from_dotenv(path: Path, model: EnvironmentModel) -> None:
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip("'\"")
        model.globals[k.strip()] = v
        model.sources.append(EnvSource(k.strip(), v, str(path), "global"))


HANDLERS = [
    (lambda p: p.name in ("serverless.yml", "serverless.yaml"), _from_serverless),
    (lambda p: p.name in ("template.yml", "template.yaml", "sam.yaml"), _from_cfn),
    (lambda p: p.name in ("function.yaml", "function.yml", "env.yaml", ".env.yaml"), _from_gcp_yaml),
    (lambda p: p.name in ("local.settings.json",), _from_azure_settings),
    (lambda p: p.name in ("azuredeploy.json", "template.json", "main.json"), _from_arm),
    (lambda p: p.suffix == ".tf", _from_terraform),
    (lambda p: p.name == ".env", _from_dotenv),
]


def _promote_unambiguous_function_vars(model: EnvironmentModel) -> None:
    """Make a per-function variable available as a fallback when it is unambiguous.

    A variable set on one function is looked up by function name, but the name
    the analysis reports (the exported JavaScript function, say) does not always
    equal the key the manifest uses.  When every function that defines the
    variable agrees on its value there is nothing to disambiguate, so it is also
    published globally; a variable defined differently per function is left
    alone, because guessing one of the values would be wrong.
    """
    seen: dict[str, set[str]] = {}
    for env in model.per_function.values():
        for name, value in env.items():
            seen.setdefault(name, set()).add(value)
    for name, values in seen.items():
        if name not in model.globals and len(values) == 1:
            model.globals[name] = next(iter(values))


def build_environment_model(root: Path, vendor: str = "unknown") -> EnvironmentModel:
    """Scan `root` for deployment artifacts and recover the environment they set."""
    model = EnvironmentModel(vendor=vendor)
    for path in sorted(root.rglob("*")):
        if not path.is_file() or "node_modules" in path.parts or ".git" in path.parts:
            continue
        for matches, handler in HANDLERS:
            if matches(path):
                try:
                    handler(path, model)
                except Exception as exc:  # a malformed artifact must not abort analysis
                    model.sources.append(
                        EnvSource("<error>", f"{type(exc).__name__}: {exc}", str(path), "global")
                    )
                break
    _promote_unambiguous_function_vars(model)
    return model


# ---------------------------------------------------------------------------
# Substitution
# ---------------------------------------------------------------------------
def resolve_token(token: str, model: EnvironmentModel, function: str | None = None):
    """Substitute `${env:NAME}` markers in `token`.

    Returns `(resolved, unresolved_names)`.  A token keeps its markers when the
    deployment does not define the variable, so the caller can tell "resolved
    to a concrete resource" from "still unknown".
    """
    unresolved: list[str] = []

    def sub(match: re.Match) -> str:
        name = match.group(1)
        value = model.lookup(name, function)
        if value is None:
            unresolved.append(name)
            return match.group(0)
        return value

    return ENV_MARKER.sub(sub, token), unresolved


def has_marker(token: str) -> bool:
    return bool(ENV_MARKER.search(token))
