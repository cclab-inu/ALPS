#!/usr/bin/env python3
"""ALPS adaptive code integration.

Takes a function package plus the allowlist the extraction phase produced and
returns a package whose SDK calls are checked by the in-function verifier.

Two backends implement the same interface, which is what makes the ablation in
a like-for-like comparison:

  `deterministic`  A rule-driven instrumenter.  It injects a prologue that
                   installs the verifier on the SDK's own interception point
                   (aws-sdk `customizeRequests` / v3 middleware, botocore
                   events) and wraps fluent GCP / Azure clients in a proxy that
                   maps method names to permissions.  No call site is rewritten,
                   so the transformation cannot change program behaviour.

  `llm`            The fine-tuned ALPS model, which rewrites
                   the function body directly.  It adapts to shapes no rule
                   covers, at the cost of the uncertainty a generative model introduces.

The deterministic backend is the default because a wrong rewrite of a
production function is a worse failure than a missed instrumentation site.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RUNTIME = ROOT / "runtime"

JS_PROLOGUE = """\
/* --- ALPS runtime verification (generated) --------------------------- */
const __alps = require('%(rel)s/alps/alps-runtime.js');
const __alpsCatalog = require('%(rel)s/alps/alps-catalog.js');
const __alpsVerifier = new __alps.Verifier({
  allowlist: require('%(rel)s/alps/allowlist.json'),
  mode: process.env.ALPS_MODE || 'enforce',
});
const __alpsCat = new __alpsCatalog.Catalog({
  catalog: require('%(rel)s/alps/catalog.runtime.json'),
  accountId: %(account)s,
  region: %(region)s,
  context: %(context)s,
});
/* Instrument every SDK client this module creates, without rewriting any
   call site: aws-sdk exposes `customizeRequests`, v3 exposes a middleware
   stack, and the fluent SDKs are wrapped in a permission-aware proxy. */
const __alpsInstall = __alps.installAuto(__alpsVerifier, __alpsCat, %(vendor)s, %(methodMap)s);
__alpsInstall();
/* ----------------------------------------------------------------------- */

"""

PY_PROLOGUE = '''\
# --- ALPS runtime verification (generated) -------------------------------
import json as _alps_json
import os as _alps_os
import sys as _alps_sys

_ALPS_ROOT = _alps_os.path.abspath(_alps_os.path.join(_alps_os.path.dirname(_alps_os.path.abspath(__file__)), %(rel)s))
_alps_sys.path.insert(0, _alps_os.path.join(_ALPS_ROOT, "alps"))
import alps_runtime as _alps  # noqa: E402
import alps_hooks as _alps_hooks  # noqa: E402

_ALPS_DIR = _alps_os.path.join(_ALPS_ROOT, "alps")
with open(_alps_os.path.join(_ALPS_DIR, "allowlist.json")) as _f:
    _ALPS_ALLOWLIST = _alps_json.load(_f)
with open(_alps_os.path.join(_ALPS_DIR, "catalog.runtime.json")) as _f:
    _ALPS_CATALOG_DOC = _alps_json.load(_f)

_alps_verifier = _alps.Verifier(
    allowlist=_ALPS_ALLOWLIST, mode=_alps_os.environ.get("ALPS_MODE", "enforce")
)
_alps_catalog = _alps.Catalog(
    catalog=_ALPS_CATALOG_DOC, account_id=%(account)s, region=%(region)s, context=%(context)s
)
# Installs a botocore event hook for every boto3 client, and wraps fluent
# GCP / Azure clients in a permission-aware proxy.  No call site is rewritten.
_alps_hooks.install(_alps_verifier, _alps_catalog, %(vendor)s, %(method_map)s)
# --------------------------------------------------------------------------

'''

GO_SNIPPET = """\
// --- ALPS runtime verification (generated) ------------------------------
//
// Go has no runtime interception point equivalent to `customizeRequests` or
// botocore events, so the verifier is installed as an AWS SDK middleware and,
// for the fluent SDKs, called from a small wrapper.  Add this to the function
// package and register it where the clients are built.
package alpsguard

import (
	"context"
	"embed"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go/middleware"

	"%(module)s/alps/alpsruntime"
)

//go:embed allowlist.json catalog.runtime.json
var assets embed.FS

var (
	Verifier *alpsruntime.Verifier
	Catalog  *alpsruntime.Catalog
)

func init() {
	allowlist, _ := assets.ReadFile("allowlist.json")
	Verifier, _ = alpsruntime.LoadBytes(allowlist, nil, "")
	catalog, _ := assets.ReadFile("catalog.runtime.json")
	Catalog, _ = alpsruntime.LoadCatalogBytes(catalog)
	// Unset values keep the runtime default, which reads the environment.
	if a := "%(account)s"; a != "" {
		Catalog.Account = a
	}
	if r := "%(region)s"; r != "" {
		Catalog.Region = r
	}
}

// WithVerifier registers the ALPS check on an aws-sdk-go-v2 client.
func WithVerifier(service string) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Initialize.Add(
			middleware.InitializeMiddlewareFunc("AlpsPermissionVerifier",
				func(ctx context.Context, in middleware.InitializeInput,
					next middleware.InitializeHandler,
				) (middleware.InitializeOutput, middleware.Metadata, error) {
					operation := middleware.GetOperationName(ctx)
					permission := Catalog.IAMPrefixFor(service) + ":" + Catalog.ActionFor(operation)
					resource := Catalog.ResourceForInput(service, in.Parameters)
					if _, err := Verifier.Check(permission, resource, nil); err != nil {
						return middleware.InitializeOutput{}, middleware.Metadata{}, err
					}
					return next.HandleInitialize(ctx, in)
				}),
			middleware.Before,
		)
	}
}

// Options returns the client option that installs the verifier.
func Options(service string) func(*aws.Config) {
	return func(cfg *aws.Config) {
		cfg.APIOptions = append(cfg.APIOptions, WithVerifier(service))
	}
}

// -------------------------------------------------------------------------
"""


def method_map(allowlist: dict) -> dict:
    """Method-name -> permission map for the fluent (GCP / Azure) SDKs.

    The receiver chain the static phase walked is not reconstructible at
    runtime from the method name alone, so the proxy checks the permission and
    lets the resource come from the arguments the call actually carries.
    """
    out: dict[str, list[str]] = {}
    for entry in allowlist.get("entries", []):
        out.setdefault(entry["service"], [])
        if entry["permission"] not in out[entry["service"]]:
            out[entry["service"]].append(entry["permission"])
    return out


def copy_runtime(dest: Path, language: str, allowlist_path: Path) -> None:
    alps = dest / "alps"
    alps.mkdir(parents=True, exist_ok=True)
    shutil.copy2(RUNTIME / "catalog.runtime.json", alps / "catalog.runtime.json")
    shutil.copy2(allowlist_path, alps / "allowlist.json")
    if language == "javascript":
        shutil.copy2(RUNTIME / "js" / "alps-runtime.js", alps / "alps-runtime.js")
        shutil.copy2(RUNTIME / "js" / "alps-catalog.js", alps / "alps-catalog.js")
        shutil.copy2(RUNTIME / "js" / "alps-install.js", alps / "alps-install.js")
    elif language == "python":
        shutil.copy2(RUNTIME / "python" / "alps_runtime.py", alps / "alps_runtime.py")
        shutil.copy2(RUNTIME / "python" / "alps_hooks.py", alps / "alps_hooks.py")
    else:
        target = alps / "alpsruntime"
        target.mkdir(exist_ok=True)
        shutil.copy2(RUNTIME / "go" / "alpsruntime" / "alps.go", target / "alps.go")


def entrypoint_files(source: Path, language: str) -> list[Path]:
    suffixes = {"javascript": (".js", ".mjs", ".cjs"), "python": (".py",), "go": (".go",)}[language]
    out = []
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if "node_modules" in path.parts or path.parts[0] == "alps":
            continue
        if "alps" in path.parts:
            continue
        out.append(path)
    return out


def deployment_values(allowlist: dict, vendor: str, account: str | None,
                      region: str | None, context: dict | None):
    """Account, region and template context for the runtime catalog.

    An explicit argument wins; otherwise the values the allowlist was resolved
    against. Anything still unknown is left unset rather than `*`, so the
    runtime falls back to the environment (`AWS_REGION`, `ALPS_ACCOUNT_ID`).
    """
    dep = dict(allowlist.get("deployment") or {})
    if vendor == "aws":
        account = account or dep.pop("account", None)
        region = region or dep.pop("region", None)
    if context is None:
        context = dep
    return account or None, region or None, context


def instrument_deterministic(
    source: Path, out: Path, allowlist_path: Path, language: str, vendor: str,
    account: str | None = None, region: str | None = None, context: dict | None = None,
) -> dict:
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(source, out, ignore=shutil.ignore_patterns("node_modules", "db", ".git"))
    allowlist = json.loads(allowlist_path.read_text())
    account, region, context = deployment_values(allowlist, vendor, account, region, context)
    if vendor == "aws" and not (account and region):
        print("[ALPS] warning: account/region not recorded in the allowlist or given; the "
              "verifier will read AWS_REGION / ALPS_ACCOUNT_ID at runtime and deny calls "
              "whose ARN it cannot complete", file=sys.stderr)
    copy_runtime(out, language, allowlist_path)

    files = entrypoint_files(out, language)
    touched = []
    mm = json.dumps(method_map(allowlist))
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        if "ALPS runtime verification" in text:
            continue
        # The runtime lives at the package root; each instrumented file needs
        # its own relative path back to it.
        depth = len(path.relative_to(out).parts) - 1
        rel = "." if depth == 0 else "/".join([".."] * depth)
        if language == "javascript":
            prologue = JS_PROLOGUE % {
                "account": json.dumps(account), "region": json.dumps(region),
                "context": json.dumps(context), "vendor": json.dumps(vendor), "methodMap": mm,
                "rel": rel,
            }
            text = insert_after_use_strict(text, prologue)
        elif language == "python":
            prologue = PY_PROLOGUE % {
                "account": repr(account), "region": repr(region),
                "context": repr(context), "vendor": repr(vendor), "method_map": mm,
                "rel": repr("." if depth == 0 else "/".join([".."] * depth)),
            }
            text = insert_after_python_header(text, prologue)
        else:
            continue  # Go is instrumented by the emitted guard package, below
        path.write_text(text, encoding="utf-8")
        touched.append(str(path.relative_to(out)))

    if language == "go":
        guard = out / "alps" / "alpsguard"
        guard.mkdir(parents=True, exist_ok=True)
        (guard / "guard.go").write_text(
            GO_SNIPPET % {"module": go_module_name(source), "account": account or "", "region": region or ""}
        )
        shutil.copy2(allowlist_path, guard / "allowlist.json")
        shutil.copy2(RUNTIME / "catalog.runtime.json", guard / "catalog.runtime.json")
        touched.append("alps/alpsguard/guard.go")

    return {
        "backend": "deterministic",
        "language": language,
        "vendor": vendor,
        "files_instrumented": touched,
        "allowlist_entries": len(allowlist.get("entries", [])),
        "deployment": {"account": account, "region": region, "context": context},
    }


def insert_after_use_strict(text: str, prologue: str) -> str:
    lines = text.splitlines(keepends=True)
    i = 0
    if lines and lines[0].strip().strip(";") in ("'use strict'", '"use strict"'):
        i = 1
    return "".join(lines[:i]) + prologue + "".join(lines[i:])


def insert_after_python_header(text: str, prologue: str) -> str:
    """Insert after the shebang, encoding declaration and module docstring."""
    lines = text.splitlines(keepends=True)
    i = 0
    while i < len(lines) and (lines[i].startswith("#!") or "coding" in lines[i][:30] and lines[i].startswith("#")):
        i += 1
    # module docstring
    rest = "".join(lines[i:]).lstrip()
    if rest.startswith(('"""', "'''")):
        quote = rest[:3]
        body = "".join(lines[i:])
        start = body.index(quote)
        end = body.index(quote, start + 3) + 3
        consumed = body[:end]
        i += consumed.count("\n") + 1
    if any("from __future__" in line for line in lines):
        j = max(k for k, line in enumerate(lines) if "from __future__" in line)
        i = max(i, j + 1)
    return "".join(lines[:i]) + prologue + "".join(lines[i:])


def go_module_name(source: Path) -> str:
    for path in list(source.rglob("go.mod")):
        for line in path.read_text().splitlines():
            if line.startswith("module "):
                return line.split(None, 1)[1].strip()
    return "alps/function"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--language", required=True, choices=["javascript", "python", "go"])
    parser.add_argument("--vendor", required=True, choices=["aws", "gcp", "azure"])
    parser.add_argument("--backend", default="deterministic", choices=["deterministic", "llm"])
    parser.add_argument("--account-id", help="default: the value recorded in the allowlist")
    parser.add_argument("--region", help="default: the value recorded in the allowlist")
    parser.add_argument("--context", help="JSON; default: the value recorded in the allowlist")
    parser.add_argument("--base-model", default="deepseek-ai/deepseek-coder-6.7b-instruct",
                        help="llm backend only")
    parser.add_argument("--adapter", help="llm backend only: LoRA adapter directory")
    parser.add_argument("--no-fallback", action="store_true",
                        help="llm backend only: fail rather than fall back to the rules")
    args = parser.parse_args()

    if args.backend == "llm":
        from integrate.llm_backend import instrument_with_llm

        report = instrument_with_llm(
            Path(args.source), Path(args.out), Path(args.allowlist),
            args.language, args.vendor,
            base_model=args.base_model, adapter=args.adapter,
            fallback=not args.no_fallback,
        )
    else:
        report = instrument_deterministic(
            Path(args.source), Path(args.out), Path(args.allowlist),
            args.language, args.vendor, args.account_id, args.region,
            json.loads(args.context) if args.context else None,
        )

    Path(args.out, "instrumentation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
