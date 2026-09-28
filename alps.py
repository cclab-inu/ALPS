#!/usr/bin/env python3
"""ALPS pipeline driver.

    python3 alps_plus/alps.py extract --source <dir> --vendor aws|gcp|azure \
        --language javascript|python|go --out <dir>

Runs the permission-extraction phase end to end: build the CodeQL database,
run the language's ALPS query, recover the deployment environment, resolve
`${env:NAME}` markers, and emit the least-privilege policy plus the runtime
allowlist consumed by the in-function verifier.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from envresolve.resolver import build_environment_model  # noqa: E402
from policy.builder import (  # noqa: E402
    build_requirements,
    deployment_context,
    load_rows,
    resolution_stats,
    to_allowlist,
    to_policy,
)

EXT_TO_LANGUAGE = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
                   ".ts": "javascript", ".py": "python", ".go": "go"}

VENDOR_HINTS = {
    "aws": ("aws-sdk", "@aws-sdk/", "boto3", "aws-sdk-go"),
    "gcp": ("@google-cloud/", "google.cloud", "cloud.google.com/go"),
    "azure": ("@azure/", "azure.storage", "azure.cosmos", "azure-sdk-for-go"),
}


def find_codeql(explicit: str | None) -> str:
    for candidate in (explicit, os.environ.get("CODEQL"), "codeql",
                      str(Path.home() / "tools/codeql/codeql")):
        if not candidate:
            continue
        resolved = shutil.which(candidate) or (candidate if Path(candidate).exists() else None)
        if resolved:
            return resolved
    raise SystemExit("codeql not found; pass --codeql-bin or set $CODEQL")


def detect_language(source: Path) -> str:
    counts: dict[str, int] = {}
    for path in source.rglob("*"):
        if path.is_file() and "node_modules" not in path.parts:
            lang = EXT_TO_LANGUAGE.get(path.suffix)
            if lang:
                counts[lang] = counts.get(lang, 0) + 1
    if not counts:
        raise SystemExit(f"no JavaScript / Python / Go sources under {source}")
    return max(counts, key=counts.get)


def detect_vendor(source: Path) -> str:
    score = {v: 0 for v in VENDOR_HINTS}
    for path in source.rglob("*"):
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        if path.suffix not in (".js", ".ts", ".py", ".go", ".json", ".yml", ".yaml", ".mod"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for vendor, hints in VENDOR_HINTS.items():
            score[vendor] += sum(text.count(h) for h in hints)
    return max(score, key=score.get)


DEPLOY_CONFIG_NAMES = {
    "serverless.yml", "serverless.yaml", "template.yml", "template.yaml", "sam.yaml",
    "function.yaml", "function.yml", "env.yaml", ".env.yaml", "local.settings.json",
    "azuredeploy.json", "main.json", ".env",
}


def find_config_root(source: Path) -> Path:
    """Deployment config often sits above the language's source root.

    A Go module is indexed from the directory holding `go.mod`, which is
    typically `src/`, while `serverless.yml` lives one level up -- so walk up
    (bounded) until a deployment artifact appears.
    """
    candidate = source
    for _ in range(3):
        for path in candidate.rglob("*"):
            if path.is_file() and (path.name in DEPLOY_CONFIG_NAMES or path.suffix == ".tf"):
                return candidate
        if candidate.parent == candidate:
            break
        candidate = candidate.parent
    return source


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True)


def extract(args: argparse.Namespace) -> int:
    codeql = find_codeql(args.codeql_bin)
    source = Path(args.source).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    language = args.language or detect_language(source)
    vendor = args.vendor or detect_vendor(source)
    query = ROOT / "queries" / language / "Alps.ql"
    if not query.exists():
        raise SystemExit(f"no ALPS query for language {language}")

    # CodeQL cannot index a tree containing a stale database directory.
    db = Path(args.db) if args.db else out / "db"
    timings: dict[str, float] = {}

    t0 = time.perf_counter()
    if not (args.reuse_db and db.exists()):
        if db.exists():
            shutil.rmtree(db)
        create = run([codeql, "database", "create", str(db), f"--language={language}",
                      f"--source-root={source}"])
        if create.returncode != 0:
            (out / "database_create.stderr").write_text(create.stderr)
            raise SystemExit(f"CodeQL database create failed:\n{create.stderr[-2000:]}")
    t1 = time.perf_counter()
    timings["database_create_s"] = round(t1 - t0, 3)

    bqrs, csv_path = out / "alps.bqrs", out / "alps.csv"
    q = run([codeql, "query", "run", str(query), f"--database={db}", f"--output={bqrs}"])
    if q.returncode != 0:
        (out / "query.stderr").write_text(q.stderr)
        raise SystemExit(f"CodeQL query failed:\n{q.stderr[-2000:]}")
    t2 = time.perf_counter()
    timings["query_s"] = round(t2 - t1, 3)

    d = run([codeql, "bqrs", "decode", "--format=csv", f"--output={csv_path}", str(bqrs)])
    if d.returncode != 0:
        raise SystemExit(f"CodeQL bqrs decode failed:\n{d.stderr[-2000:]}")
    t3 = time.perf_counter()
    timings["decode_s"] = round(t3 - t2, 3)

    rows = load_rows(csv_path)
    config_root = Path(args.config_root).resolve() if args.config_root else find_config_root(source)
    env = build_environment_model(config_root, vendor)
    reqs = build_requirements(rows, env, account=args.account_id, region=args.region)
    t4 = time.perf_counter()
    timings["policy_s"] = round(t4 - t3, 3)
    timings["total_s"] = round(t4 - t0, 3)

    policy = to_policy(reqs, vendor)
    allowlist = to_allowlist(
        reqs, vendor, env,
        deployment=deployment_context(env, vendor, args.account_id, args.region),
    )
    stats = resolution_stats(rows, env)

    (out / "policy.json").write_text(json.dumps(policy, indent=2) + "\n")
    (out / "allowlist.json").write_text(json.dumps(allowlist, indent=2) + "\n")
    (out / "environment.json").write_text(
        json.dumps(
            {"vendor": vendor, "globals": env.globals, "per_function": env.per_function,
             "sources": [s.__dict__ for s in env.sources]},
            indent=2,
        ) + "\n"
    )
    summary = {
        "source": str(source), "config_root": str(config_root),
        "vendor": vendor, "language": language,
        "rows": len(rows), "requirements": len(reqs),
        "unique_permissions": len({r.permission for r in reqs}),
        "unique_resources": len({r.resource for r in reqs}),
        "functions_covered": sorted({r.function for r in reqs}),
        "env_resolution": stats, "timings": timings,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    print(f"[ALPS] {source.name}: vendor={vendor} language={language} "
          f"rows={len(rows)} requirements={len(reqs)} "
          f"permissions={summary['unique_permissions']} "
          f"env-resolved={stats['rows_env_resolved']}/{stats['rows_with_env_marker']} "
          f"total={timings['total_s']}s")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    ex = sub.add_parser("extract", help="run the permission extraction phase")
    ex.add_argument("--source", required=True)
    ex.add_argument("--out", required=True)
    ex.add_argument("--vendor", choices=["aws", "gcp", "azure"])
    ex.add_argument("--language", choices=["javascript", "python", "go"])
    ex.add_argument("--account-id", default="*")
    ex.add_argument("--region", default="*")
    ex.add_argument("--codeql-bin")
    ex.add_argument("--db")
    ex.add_argument("--reuse-db", action="store_true")
    ex.add_argument("--config-root", help="where to look for deployment config (default: auto)")
    ex.set_defaults(func=extract)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
