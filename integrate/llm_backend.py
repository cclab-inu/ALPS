#!/usr/bin/env python3
"""LLM-based adaptive code integration.

Dataset construction
    Training pairs are (function source + least-privilege policy + triggers) ->
    (instrumented function).  The reference output is produced by the
    deterministic instrumenter, so supervision is exact and reproducible rather
    than hand-written; the model's job is to generalise the same transformation
    to SDK shapes the rules do not cover.

Verification-code generation
    The fine-tuned model rewrites the function.  Because a wrong rewrite is a
    worse failure than a missed instrumentation site, every
    generation is validated -- it must parse, must keep the handler exports the
    original had, and must actually contain a verifier call -- and anything that
    fails validation falls back to the deterministic output.  The share that
    passes is the validity rate reported for the stage.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SYSTEM_PROMPT = """\
You are given a serverless function, the least-privilege permissions it needs, \
and its trigger configuration. Insert ALPS runtime permission verification \
into the function so that every SDK call is checked against the allowlist \
before it is issued. Preserve the function's exported handlers and behaviour. \
Return only the modified source code."""


@dataclass
class Generation:
    path: str
    ok: bool
    reason: str
    prompt_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    code: str = ""


@dataclass
class LlmReport:
    backend: str = "llm"
    model: str = ""
    adapter: str = ""
    generations: list[dict] = field(default_factory=list)
    valid: int = 0
    invalid: int = 0
    fallbacks: int = 0

    @property
    def validity_rate(self) -> float:
        total = self.valid + self.invalid
        return round(self.valid / total, 4) if total else 0.0


# ---------------------------------------------------------------------------
# dataset construction
# ---------------------------------------------------------------------------
def build_dataset(fixtures: list[Path], results_root: Path, out_path: Path) -> dict:
    """Emit a JSONL instruction dataset from the fixtures and their allowlists."""
    from integrate.instrument import instrument_deterministic

    records = []
    tmp = out_path.parent / "_dataset_tmp"
    for fixture in fixtures:
        key = fixture.name
        allowlist = results_root / key / "allowlist.json"
        if not allowlist.exists():
            continue
        meta = json.loads((results_root / key / "summary.json").read_text())
        language, vendor = meta["language"], meta["vendor"]
        source = fixture / "src" if (fixture / "src" / "go.mod").exists() else fixture

        instrument_deterministic(
            source, tmp, allowlist, language, vendor, "123456789012", "ap-northeast-2", {}
        )
        policy = json.loads((results_root / key / "policy.json").read_text())
        triggers = detect_triggers(fixture)

        suffix = {"javascript": ".js", "python": ".py", "go": ".go"}[language]
        for original in sorted(source.rglob(f"*{suffix}")):
            if "node_modules" in original.parts or "alps" in original.parts:
                continue
            rel = original.relative_to(source)
            produced = tmp / rel
            if not produced.exists():
                continue
            records.append(
                {
                    "instruction": SYSTEM_PROMPT,
                    "input": {
                        "language": language,
                        "vendor": vendor,
                        "code": original.read_text(encoding="utf-8", errors="replace"),
                        "least_privilege_policy": policy,
                        "triggers": triggers,
                    },
                    "output": produced.read_text(encoding="utf-8", errors="replace"),
                    "source": f"{key}/{rel}",
                }
            )
    if tmp.exists():
        shutil.rmtree(tmp)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    langs: dict[str, int] = {}
    for r in records:
        langs[r["input"]["language"]] = langs.get(r["input"]["language"], 0) + 1
    return {"records": len(records), "by_language": langs, "path": str(out_path)}


def detect_triggers(fixture: Path) -> list[str]:
    """Recover trigger kinds from the deployment artifacts."""
    triggers: set[str] = set()
    for path in fixture.rglob("*"):
        if not path.is_file() or path.suffix not in (".yml", ".yaml", ".json"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "httpApi" in text or "http:" in text or "httpsTrigger" in text:
            triggers.add("api")
        if "eventBridge" in text or "s3:" in text or "sqs:" in text or "eventTrigger" in text:
            triggers.add("event")
    return sorted(triggers) or ["direct"]


# ---------------------------------------------------------------------------
# generation
# ---------------------------------------------------------------------------
LANGUAGE_HINT = re.compile(r"Here is an? (JavaScript|Python|Go)\b", re.I)


def record_language(record: dict) -> str:
    """The language a dataset record is written in.

    Records this repository generates carry it explicitly; the published ALPS
    dataset states it in the instruction text instead, so fall back to that and
    finally to a guess from the source itself.
    """
    explicit = (record.get("input") or {}).get("language")
    if explicit:
        return explicit
    m = LANGUAGE_HINT.search(record.get("instruction") or "")
    if m:
        return m.group(1).lower()
    code = (record.get("input") or {}).get("code", "")
    if "def " in code or "import os" in code:
        return "python"
    if "func " in code and "package " in code:
        return "go"
    return "javascript"


def load_tokenizer(model_id: str):
    """Load a tokenizer that actually round-trips this model's code output.

    On some transformers releases `AutoTokenizer` resolves this checkpoint to
    the slow sentencepiece implementation, which silently drops every space and
    newline from generated code -- the output looks plausible and is uniformly
    unparseable.  The loaded tokenizer is therefore probed on a known string and
    the byte-level BPE implementation is used when the probe fails.
    """
    from transformers import AutoTokenizer, PreTrainedTokenizerFast

    probe = "const x = 1;\nreturn x;"

    def round_trips(tok) -> bool:
        try:
            ids = tok(probe, return_tensors="pt")["input_ids"][0]
            return tok.decode(ids, skip_special_tokens=True).strip() == probe
        except Exception:
            return False

    tok = AutoTokenizer.from_pretrained(model_id)
    if round_trips(tok):
        return tok
    fast = PreTrainedTokenizerFast.from_pretrained(model_id)
    if not round_trips(fast):
        raise RuntimeError(
            f"no tokenizer for {model_id} round-trips source code; "
            "generation would be silently corrupted"
        )
    return fast


class LlmInstrumenter:
    def __init__(self, base_model: str, adapter: str | None, max_new_tokens: int = 2048,
                 dtype: str = "float16"):
        import torch
        from transformers import AutoModelForCausalLM

        self.base_model = base_model
        self.adapter = adapter or ""
        self.max_new_tokens = max_new_tokens
        self.tokenizer = load_tokenizer(base_model)
        model = AutoModelForCausalLM.from_pretrained(
            base_model,
            dtype=getattr(torch, dtype),
            device_map="auto",
        )
        if adapter:
            from peft import PeftModel

            model = PeftModel.from_pretrained(model, adapter)
        model.eval()
        self.model = model
        self.torch = torch

    def prompt(self, record: dict) -> str:
        # A record carrying its own `instruction` is replayed with that prompt,
        # so a published dataset is evaluated exactly as its model was trained
        # rather than against a prompt this file happens to define.
        system = record.get("instruction") or SYSTEM_PROMPT
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps(record["input"], indent=2)},
        ]
        return self.tokenizer.apply_chat_template(
            messages, add_generation_prompt=True, tokenize=False
        )

    def generate(self, records: list[dict], batch_size: int = 1) -> list[Generation]:
        """Generate for a list of records, batching to measure throughput."""
        out: list[Generation] = []
        for start in range(0, len(records), batch_size):
            batch = records[start : start + batch_size]
            prompts = [self.prompt(r) for r in batch]
            self.tokenizer.padding_side = "left"
            if self.tokenizer.pad_token is None:
                self.tokenizer.pad_token = self.tokenizer.eos_token
            enc = self.tokenizer(prompts, return_tensors="pt", padding=True).to(self.model.device)
            t0 = time.perf_counter()
            with self.torch.no_grad():
                ids = self.model.generate(
                    **enc,
                    max_new_tokens=self.max_new_tokens,
                    do_sample=False,
                    pad_token_id=self.tokenizer.pad_token_id,
                    eos_token_id=self.tokenizer.eos_token_id,
                )
            elapsed = time.perf_counter() - t0
            for i, record in enumerate(batch):
                generated = ids[i][enc["input_ids"].shape[1] :]
                text = self.tokenizer.decode(generated, skip_special_tokens=True)
                out.append(
                    Generation(
                        path=record.get("source", "?"),
                        ok=True,
                        reason="generated",
                        prompt_tokens=int(enc["input_ids"].shape[1]),
                        output_tokens=int((generated != self.tokenizer.pad_token_id).sum()),
                        seconds=elapsed / len(batch),
                        code=strip_code_fence(text),
                    )
                )
        return out


def strip_code_fence(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        return "\n".join(lines)
    return text


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------
def check_generation(code: str, original: str, language: str) -> dict:
    """Grade a generation on three separable criteria.

    They are kept apart because they answer different questions.  `parses` and
    `keeps_interface` ask whether the output is *deployable at all*, and a model
    trained for any instrumentation idiom should satisfy them.  `has_verifier`
    additionally asks whether it emitted the ALPS idiom specifically, which a
    model trained on a different one will fail regardless of output quality --
    so reporting a single pass rate would confuse "generated bad code" with
    "generated good code for the wrong target".
    """
    result = {"parses": False, "keeps_interface": False, "has_verifier": False,
              "reason": "ok"}
    if not code.strip():
        result["reason"] = "empty"
        return result

    if language == "python":
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            result["reason"] = f"syntax: {e.msg}"
            return result
        result["parses"] = True
        expected = {n.name for n in ast.walk(ast.parse(original))
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        got = {n.name for n in ast.walk(tree)
               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        result["keeps_interface"] = expected <= got
        if not result["keeps_interface"]:
            result["reason"] = f"dropped functions: {sorted(expected - got)}"
        result["has_verifier"] = "_alps" in code
    elif language == "javascript":
        import tempfile

        # `node --check` parses as CommonJS for `.js` and as a module for
        # `.mjs`; serverless code appears in both dialects, and judging ESM by
        # the CommonJS grammar reports a syntax error for valid code.
        parsed, detail = False, ""
        for suffix in (".js", ".mjs"):
            with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False) as f:
                f.write(code)
                tmp = f.name
            proc = subprocess.run(["node", "--check", tmp], text=True, capture_output=True)
            Path(tmp).unlink(missing_ok=True)
            if proc.returncode == 0:
                parsed = True
                break
            errors = [l for l in proc.stderr.strip().splitlines() if "Error" in l]
            detail = errors[-1][:120] if errors else "parse failed"
        if not parsed:
            result["reason"] = "syntax: " + detail
            return result
        result["parses"] = True
        # Both module systems, since the corpus contains both.
        exported = set(re.findall(r"exports\.(\w+)", original))
        exported |= set(re.findall(r"export\s+(?:async\s+)?function\s+(\w+)", original))
        exported |= set(re.findall(r"export\s+const\s+(\w+)", original))
        missing = [e for e in exported
                   if f"exports.{e}" not in code
                   and not re.search(rf"export\s+(?:async\s+)?function\s+{e}\b", code)
                   and not re.search(rf"export\s+const\s+{e}\b", code)]
        result["keeps_interface"] = not missing
        if missing:
            result["reason"] = f"dropped exports: {missing}"
        result["has_verifier"] = "__alps" in code
    else:
        proc = subprocess.run(["gofmt", "-e"], input=code, text=True, capture_output=True)
        if proc.returncode != 0:
            result["reason"] = "syntax: " + proc.stderr.strip().splitlines()[-1][:120]
            return result
        result["parses"] = True
        missing = [f for f in re.findall(r"^func ([A-Z]\w*)", original, re.M)
                   if f"func {f}" not in code]
        result["keeps_interface"] = not missing
        if missing:
            result["reason"] = f"dropped functions: {missing}"
        result["has_verifier"] = "alpsguard" in code or "alpsruntime" in code

    if result["parses"] and result["keeps_interface"] and not result["has_verifier"]:
        result["reason"] = "no ALPS verifier call"
    return result


def validate(code: str, original: str, language: str) -> tuple[bool, str]:
    """Usable as ALPS instrumentation: all three criteria must hold."""
    r = check_generation(code, original, language)
    ok = r["parses"] and r["keeps_interface"] and r["has_verifier"]
    return ok, r["reason"]



def instrument_with_llm(source: Path, out: Path, allowlist: Path, language: str, vendor: str,
                        *, base_model: str = "deepseek-ai/deepseek-coder-6.7b-instruct",
                        adapter: str | None = None, fallback: bool = True) -> dict:
    """Instrument a package with the fine-tuned model, falling back on failure."""
    from integrate.instrument import instrument_deterministic

    # The deterministic result is both the fallback and the reference output.
    deterministic_out = out.parent / (out.name + "_deterministic")
    instrument_deterministic(source, deterministic_out, allowlist, language, vendor)

    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(deterministic_out, out)

    policy_path = allowlist.parent / "policy.json"
    policy = json.loads(policy_path.read_text()) if policy_path.exists() else {}
    triggers = detect_triggers(source)

    suffix = {"javascript": ".js", "python": ".py", "go": ".go"}[language]
    records = []
    for original in sorted(source.rglob(f"*{suffix}")):
        if "node_modules" in original.parts or "alps" in original.parts:
            continue
        records.append(
            {
                "input": {
                    "language": language, "vendor": vendor,
                    "code": original.read_text(encoding="utf-8", errors="replace"),
                    "least_privilege_policy": policy, "triggers": triggers,
                },
                "source": str(original.relative_to(source)),
                "_path": original,
            }
        )

    report = LlmReport(model=base_model, adapter=adapter or "")
    instrumenter = LlmInstrumenter(base_model, adapter)
    generations = instrumenter.generate(records)

    for record, gen in zip(records, generations):
        original_code = record["input"]["code"]
        ok, reason = validate(gen.code, original_code, language)
        entry = {
            "file": record["source"], "valid": ok, "reason": reason,
            "seconds": round(gen.seconds, 3),
            "prompt_tokens": gen.prompt_tokens, "output_tokens": gen.output_tokens,
        }
        if ok:
            (out / record["source"]).write_text(gen.code, encoding="utf-8")
            report.valid += 1
        else:
            report.invalid += 1
            if fallback:
                report.fallbacks += 1
                entry["fallback"] = "deterministic"
        report.generations.append(entry)

    shutil.rmtree(deterministic_out, ignore_errors=True)
    return {
        "backend": "llm",
        "model": report.model,
        "adapter": report.adapter,
        "language": language,
        "vendor": vendor,
        "files": len(records),
        "valid": report.valid,
        "invalid": report.invalid,
        "fallbacks": report.fallbacks,
        "validity_rate": report.validity_rate,
        "generations": report.generations,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    ds = sub.add_parser("dataset", help="build the training set")
    ds.add_argument("--fixtures", nargs="+", required=True)
    ds.add_argument("--results", required=True)
    ds.add_argument("--out", required=True)

    gen = sub.add_parser("instrument", help="instrument a package with the model")
    gen.add_argument("--source", required=True)
    gen.add_argument("--allowlist", required=True)
    gen.add_argument("--out", required=True)
    gen.add_argument("--language", required=True)
    gen.add_argument("--vendor", required=True)
    gen.add_argument("--base-model", default="deepseek-ai/deepseek-coder-6.7b-instruct")
    gen.add_argument("--adapter")

    args = parser.parse_args()
    if args.command == "dataset":
        out = build_dataset([Path(f) for f in args.fixtures], Path(args.results), Path(args.out))
    else:
        out = instrument_with_llm(
            Path(args.source), Path(args.out), Path(args.allowlist),
            args.language, args.vendor,
            base_model=args.base_model, adapter=args.adapter,
        )
    print(json.dumps(out, indent=2)[:4000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
