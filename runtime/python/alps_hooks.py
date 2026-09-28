"""Automatic installation of the ALPS verifier into a Python function package
.

No call site is rewritten.  Each SDK family is intercepted at the point it
already provides for cross-cutting concerns:

  boto3        every operation fires botocore's `provide-client-params` event,
               which carries the operation model and the caller's parameters.
  GCP / Azure  the fluent clients have no such point, so the SDK modules'
               classes are wrapped in a proxy that checks the permission a
               method maps to and reads the resource off the receiver chain the
               proxy has been recording.
"""

from __future__ import annotations

import functools
import re
import sys

PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

# Method names that select a resource rather than perform an operation.
SELECTOR_HINTS = {
    "bucket", "blob", "get_blob", "get_bucket", "file", "object", "topic", "topic_path",
    "subscription", "subscription_path", "collection", "document", "dataset", "table",
    "database", "container", "get_container_client", "get_blob_client", "get_queue_client",
    "get_table_client", "get_database_client", "get_queue_sender", "get_queue_receiver",
    "queue_path", "secret_path",
}


class _Fluent:
    """Proxy that records selector arguments and checks operation calls."""

    __slots__ = ("_target", "_ctx", "_roles")

    def __init__(self, target, ctx, roles=()):
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_ctx", ctx)
        object.__setattr__(self, "_roles", tuple(roles))

    def __getattr__(self, name):
        value = getattr(self._target, name)
        if not callable(value):
            return value
        ctx, roles = self._ctx, self._roles

        @functools.wraps(value)
        def wrapper(*args, **kwargs):
            first = args[0] if args and isinstance(args[0], str) else None
            if name in SELECTOR_HINTS:
                nxt = value(*args, **kwargs)
                return _Fluent(nxt, ctx, roles + ((first,) if first else ()))
            permission = ctx["permission_for"](ctx["service"], name)
            if permission:
                collected = roles + ((first,) if first else ())
                ctx["verifier"].check(
                    permission,
                    ctx["resource_for"](ctx["service"], collected),
                    sdk=ctx["vendor"],
                    operation=name,
                )
            return value(*args, **kwargs)

        return wrapper

    def __call__(self, *args, **kwargs):
        return _Fluent(self._target(*args, **kwargs), self._ctx, self._roles)

    def __repr__(self):
        return f"<ALPS guarded {self._target!r}>"


def _permission_for(method_map):
    def resolve(service, method):
        candidates = method_map.get(service, [])
        verb = method.lower()
        best = None
        for p in candidates:
            tail = re.split(r"[./]", p)[-1].lower()
            if verb in tail or tail in verb:
                if best is None or len(tail) > len(best[1]):
                    best = (p, tail)
        return best[0] if best else None

    return resolve


def _resource_for(catalog, vendor):
    def resolve(service, roles):
        templates = catalog.doc.get(vendor, {}).get("resource_template", {})
        template = templates.get(service, "")
        keys = PLACEHOLDER.findall(template)
        names = {k: roles[i] for i, k in enumerate(keys) if i < len(roles)}
        return catalog.resource_for_vendor(vendor, service, names)

    return resolve


def install_boto3(verifier, catalog):
    """Register the verifier on every boto3 client, present and future."""
    try:
        import boto3
        import botocore.session
    except ImportError:
        return False

    def hook(params=None, model=None, context=None, **kwargs):
        operation = getattr(model, "name", None)
        service_model = getattr(model, "service_model", None)
        service = getattr(service_model, "service_name", None) or "unknown"
        if not operation:
            return
        permission = f"{catalog.iam_prefix_for(service)}:{catalog.action_for(operation)}"
        verifier.check(
            permission,
            catalog.resource_for(service, params or {}),
            sdk="boto3",
            operation=operation,
        )

    # Existing default session, plus every client created from now on.
    session = boto3.DEFAULT_SESSION or boto3.Session()
    boto3.DEFAULT_SESSION = session
    session.events.register("provide-client-params.*.*", hook, unique_id="alps-verifier")

    original_client = boto3.client
    original_resource = boto3.resource

    if getattr(boto3, "_alps_installed", False):
        return True

    @functools.wraps(original_client)
    def guarded_client(*args, **kwargs):
        c = original_client(*args, **kwargs)
        c.meta.events.register("provide-client-params.*.*", hook, unique_id="alps-verifier")
        return c

    @functools.wraps(original_resource)
    def guarded_resource(*args, **kwargs):
        r = original_resource(*args, **kwargs)
        r.meta.client.meta.events.register(
            "provide-client-params.*.*", hook, unique_id="alps-verifier"
        )
        return r

    boto3.client = guarded_client
    boto3.resource = guarded_resource
    boto3._alps_installed = True
    return True


def install_fluent(verifier, catalog, vendor, method_map):
    """Wrap the GCP / Azure SDK modules already imported by the function."""
    prefixes = {"gcp": ("google.cloud",), "azure": ("azure.",)}.get(vendor, ())
    if not prefixes:
        return 0

    templates = catalog.doc.get(vendor, {}).get("resource_template", {})
    wrapped = 0
    for name, module in list(sys.modules.items()):
        if module is None or not any(name.startswith(p) for p in prefixes):
            continue
        service = _service_for_module(name, templates)
        ctx = {
            "verifier": verifier,
            "vendor": vendor,
            "service": service,
            "permission_for": _permission_for(method_map),
            "resource_for": _resource_for(catalog, vendor),
        }
        for attr in dir(module):
            if not attr[:1].isupper():
                continue
            value = getattr(module, attr, None)
            if not isinstance(value, type):
                continue
            try:
                setattr(module, attr, _Fluent(value, ctx))
                wrapped += 1
            except Exception:
                continue
    return wrapped


def _service_for_module(name: str, templates: dict) -> str:
    tail = name.split(".")[-1]
    if tail in templates:
        return tail
    for key in templates:
        if key.replace("-", "_") in name or tail in key:
            return key
    return tail


def install(verifier, catalog, vendor, method_map):
    """Install everything appropriate for `vendor`; safe to call more than once."""
    installed = {"boto3": False, "fluent": 0}
    if vendor == "aws":
        installed["boto3"] = install_boto3(verifier, catalog)
    else:
        installed["fluent"] = install_fluent(verifier, catalog, vendor, method_map)
    return installed
