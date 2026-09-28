"""ALPS in-function runtime verifier, Python.

Loads the allowlist produced by the extraction phase and checks every SDK call
against it before the call leaves the function.

Post-deployment configuration changes: allowlist entries carry
the *unresolved* ``${env:NAME}`` template beside the resolved resource.  The
template is re-resolved against the live environment on every check, so
changing a function's environment variable after deployment re-points the
allowlist at the new resource without re-running static analysis, while a call
to a resource that no variable names is still denied.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

ENV_MARKER = re.compile(r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}")
SQS_URL = re.compile(r"^https?://sqs\.([\w-]+)\.amazonaws\.com/(\d+)/(.+)$")
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
MODES = ("enforce", "monitor", "off")

RUNTIME_CATALOG = Path(__file__).resolve().parent.parent / "catalog.runtime.json"


class AlpsPermissionDenied(PermissionError):
    """Raised in `enforce` mode when a call falls outside the allowlist."""

    def __init__(self, decision: dict):
        self.decision = decision
        super().__init__(
            f"ALPS denied {decision['permission']} on {decision['resource']} "
            f"({decision['reason']})"
        )


def expand_template(template: str | None, env) -> str | None:
    """Substitute ``${env:NAME}`` markers, or return None if any is unset."""
    if not isinstance(template, str):
        return None
    missing = False

    def sub(match: re.Match) -> str:
        nonlocal missing
        value = env.get(match.group(1))
        if value is None:
            missing = True
            return match.group(0)
        return value

    out = ENV_MARKER.sub(sub, template)
    return None if missing else out


def glob_match(pattern: str, value: str) -> bool:
    if pattern == "*" or pattern == value:
        return True
    if "*" not in pattern:
        return False
    # fnmatch treats `*` as "anything", including `/`, which is what an ARN or
    # a blob path needs.
    return fnmatch.fnmatchcase(value, pattern)


def normalise_resource(value: Any, vendor: str) -> str | None:
    """Mirror of the build-time normalisation in policy/builder.py."""
    if not isinstance(value, str):
        return None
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


@dataclass
class Decision:
    allowed: bool
    reason: str
    permission: str | None = None
    resource: str | None = None
    candidates: list[str] = field(default_factory=list)
    at: float = field(default_factory=time.time)
    context: dict = field(default_factory=dict)

    def asdict(self) -> dict:
        d = self.__dict__.copy()
        d.update(d.pop("context"))
        return d


class Verifier:
    def __init__(
        self,
        allowlist: dict | None = None,
        allowlist_path: str | os.PathLike | None = None,
        env=None,
        mode: str | None = None,
        on_violation: Callable[[dict], None] | None = None,
        refresh_ms: float | None = None,
    ):
        self.mode = mode or os.environ.get("ALPS_MODE", "enforce")
        if self.mode not in MODES:
            raise ValueError(f"ALPS: unknown mode {self.mode}")
        self.env = os.environ if env is None else env
        self.on_violation = on_violation
        self.violations: list[dict] = []
        self.checks = 0
        # Re-reading the environment on every call dominates the per-check cost,
        # so configuration is re-examined at most this often.  Zero means always,
        # which the configuration-change tests use.
        self.refresh_ms = (
            float(os.environ.get("ALPS_REFRESH_MS", 100)) if refresh_ms is None else refresh_ms
        )
        self._last_refresh = 0.0
        path = allowlist_path or os.environ.get("ALPS_ALLOWLIST", "allowlist.json")
        doc = allowlist if allowlist is not None else json.loads(Path(path).read_text())
        self.vendor = doc.get("vendor")
        self.entries = doc.get("entries", [])
        self._env_stamp = self._stamp_env()
        self._index = self._build_index()

    # -- allowlist expansion -------------------------------------------------
    def _env_names(self) -> Iterable[str]:
        for entry in self.entries:
            for m in ENV_MARKER.finditer(entry.get("resource_template") or ""):
                yield m.group(1)

    def _stamp_env(self) -> str:
        return " ".join(
            f"{n}={self.env.get(n, '')}" for n in sorted(set(self._env_names()))
        )

    def _build_index(self) -> dict[str, list[dict]]:
        index: dict[str, list[dict]] = {}
        for entry in self.entries:
            live = expand_template(entry.get("resource_template"), self.env)
            effective = live if live is not None else entry.get("resource", "*")
            # A template can expand to a fully-qualified identifier the
            # deployment supplied verbatim -- an SQS queue URL, say -- so apply
            # the same normalisation the extraction phase applied.
            qualified = normalise_resource(effective, self.vendor or "")
            if qualified:
                effective = qualified
            index.setdefault(entry["permission"], []).append(
                dict(entry, effective=effective)
            )
        return index

    def refresh_if_config_changed(self) -> bool:
        if self.refresh_ms > 0:
            now = time.monotonic() * 1000.0
            if now - self._last_refresh < self.refresh_ms:
                return False
            self._last_refresh = now
        stamp = self._stamp_env()
        if stamp != self._env_stamp:
            self._env_stamp = stamp
            self._index = self._build_index()
            return True
        return False

    # -- decision ------------------------------------------------------------
    def check(self, permission: str, resource: str | None = None, **context) -> Decision:
        self.checks += 1
        if self.mode == "off":
            return Decision(True, "disabled")
        self.refresh_if_config_changed()

        candidates = self._index.get(permission, [])
        for c in candidates:
            if resource is None:
                if c["effective"] == "*":
                    return Decision(True, "action-only", permission, resource)
                continue
            if glob_match(c["effective"], resource):
                return Decision(True, "allowlisted", permission, resource)

        decision = Decision(
            allowed=False,
            reason="resource-not-allowed" if candidates else "permission-not-allowed",
            permission=permission,
            resource=resource,
            candidates=[c["effective"] for c in candidates],
            context=context,
        )
        self.violations.append(decision.asdict())
        if self.on_violation:
            self.on_violation(decision.asdict())
        else:
            print(f"[ALPS] permission abuse blocked: {json.dumps(decision.asdict())}")
        if self.mode == "enforce":
            raise AlpsPermissionDenied(decision.asdict())
        return decision

    def report(self) -> dict:
        return {
            "mode": self.mode,
            "vendor": self.vendor,
            "entries": len(self.entries),
            "checks": self.checks,
            "violations": self.violations,
        }


class Catalog:
    """Runtime half of the ALPS catalog: prefixes, resource params, templates."""

    def __init__(self, catalog: dict | None = None, account_id: str | None = None,
                 region: str | None = None, context: dict | None = None):
        self.doc = catalog if catalog is not None else json.loads(RUNTIME_CATALOG.read_text())
        self.account = account_id or os.environ.get("ALPS_ACCOUNT_ID", "*")
        self.region = region or os.environ.get("AWS_REGION") or os.environ.get("ALPS_REGION", "*")
        self.context = context or {}

    @staticmethod
    def action_for(operation: str) -> str:
        """botocore reports the API operation name directly (`PutItem`)."""
        bare = operation[:-7] if operation.endswith("Command") else operation
        return bare[:1].upper() + bare[1:]

    def iam_prefix_for(self, service: str) -> str:
        return self.doc["aws"]["iam_prefix"].get(service, service)

    def resource_for(self, service: str, params: dict) -> str | None:
        meta = self.doc["aws"]["resources"].get(service)
        if not meta or not meta.get("params"):
            return None
        bound = {}
        for name in meta["params"]:
            raw = params.get(name)
            if isinstance(raw, str):
                bound[name] = raw
            elif isinstance(raw, (list, tuple)) and raw and isinstance(raw[0], str):
                bound[name] = raw[0]
        if not bound:
            return None
        if len(bound) == 1:
            qualified = normalise_resource(next(iter(bound.values())), "aws")
            if qualified:
                return qualified
        known = {"account": self.account, "region": self.region, **self.context, **bound}
        return PLACEHOLDER.sub(lambda m: known.get(m.group(1), "*"), meta["arn"])

    def resource_for_vendor(self, vendor: str, service: str, roles: dict) -> str | None:
        template = self.doc.get(vendor, {}).get("resource_template", {}).get(service)
        if not template:
            return None
        known = {**self.context, **roles}
        return PLACEHOLDER.sub(lambda m: known.get(m.group(1), "*"), template)


# ---------------------------------------------------------------------------
# boto3 / botocore instrumentation
# ---------------------------------------------------------------------------
def guard_boto3_client(client, verifier: Verifier, catalog: Catalog, service: str | None = None):
    """Register a `before-call` hook on a boto3 client.

    botocore fires `before-call` with the resolved operation model and the
    request parameters, which is exactly the (action, resource) pair the
    allowlist is keyed on, and it fires before the request is signed and sent.
    """
    svc = service or getattr(getattr(client, "meta", None), "service_model", None)
    svc = getattr(svc, "service_name", None) or service or "unknown"

    def before_call(model=None, params=None, **kwargs):
        operation = getattr(model, "name", None)
        if not operation:
            return
        permission = f"{catalog.iam_prefix_for(svc)}:{catalog.action_for(operation)}"
        body = (params or {}).get("body") if isinstance(params, dict) else None
        request = kwargs.get("request_dict") or body or {}
        resource = catalog.resource_for(svc, request if isinstance(request, dict) else {})
        verifier.check(permission, resource, sdk="boto3", operation=operation)

    client.meta.events.register("before-call.*.*", before_call)
    return client


def guard_boto3_params(client, verifier: Verifier, catalog: Catalog, service: str | None = None):
    """`provide-client-params` variant: sees the caller's keyword arguments.

    `before-call` only exposes the serialised request, which for some protocols
    has already lost the parameter names the ARN template needs, so this hook is
    the one used by default.
    """
    svc = service
    if svc is None:
        model = getattr(getattr(client, "meta", None), "service_model", None)
        svc = getattr(model, "service_name", None) or "unknown"

    def provide_params(params=None, model=None, **kwargs):
        operation = getattr(model, "name", None)
        if not operation:
            return
        permission = f"{catalog.iam_prefix_for(svc)}:{catalog.action_for(operation)}"
        resource = catalog.resource_for(svc, params or {})
        verifier.check(permission, resource, sdk="boto3", operation=operation)

    client.meta.events.register("provide-client-params.*.*", provide_params)
    return client


def guard(verifier: Verifier, permission: str, resource: str | None = None):
    """Generic guard for the fluent GCP / Azure SDKs.

    Those express the operation and the resource through the receiver chain
    rather than a request object, so the instrumented call site supplies both --
    the shape the LLM integration stage emits.
    """
    return verifier.check(permission, resource)
