#!/usr/bin/env python3
"""Audit a directory of approval traces and report PASS / GAPS / FAIL.

A trace is one run of an InspectablePlan (the ``trace.jsonl`` format
from `plan-trace <https://github.com/anubhav9369/plan-trace>`_: one
JSON event per line with ``step_id``, ``ts``, ``modality``, ``kind``,
``ref``, ``note``). Before a trace is shared or signed off, it should
be audited: every event needs its evidence reference, every
irreversible step (``kind == "send"``) needs two modalities of proof,
no secrets may be left in notes or refs, and the file itself must
parse cleanly in timestamp order.

Checks per trace file:

* malformed JSON lines, or events missing ``step_id`` / ``ts`` — FAIL
* secrets in ``note`` or ``ref`` (emails, phone-like digit runs,
  ``sk-`` / ``ghp_`` / ``gho_`` / ``github_pat_`` / ``AKIA`` / ``xox``
  tokens, ``api_key=`` / ``token=`` / ``password=`` assignments,
  credential URLs) — FAIL
* events with an empty evidence ``ref`` — GAPS
* irreversible (``send``) steps proven by a single modality — GAPS
* timestamps running out of order — GAPS

Usage::

    python3 plan_trace_audit.py <dir> [--recursive] [--strict] [--json]

Exit codes: ``0`` = every trace PASS, ``1`` = at least one trace has
GAPS (``--strict`` turns this into ``3``), ``3`` = at least one trace
FAIL, or INVALID input (missing directory, no trace files).
Stdlib only — no dependencies.

Part of the Week 4 multimodal-tracing toolset for BRJP26100123 —
Building Trustworthy AI Systems through Explainability and
Human-in-the-Loop Control (BITS-RMIT).
"""

import argparse
import json
import os
import re
import sys

SECRET_PATTERNS = [
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("phone", re.compile(r"(?<!\d)(?<!\d-)(\d[\d\s-]{9,15}\d)(?!\d)")),
    ("token", re.compile(r"(sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{20,}|"
                         r"gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                         r"AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{8,}|"
                         r"hf_[A-Za-z0-9]{20,})")),
    ("credential-assignment",
     re.compile(r"(?i)\b(api_key|apikey|token|password|passwd|secret)\s*=\s*\S+")),
    ("credential-url",
     re.compile(r"https?://[^\s/@:]+:[^\s/@]+@[^\s/]+")),
]

REQUIRED_FIELDS = ("step_id", "ts")


def find_secrets(text):
    """Return the names of the secret patterns found in ``text``."""
    found = []
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text or ""):
            found.append(name)
    return found


def audit_trace(path):
    """Audit one trace file. Returns a dict with counts and findings.

    Findings are ``(severity, message)`` tuples, severity ``"fail"``
    or ``"gap"``. The trace verdict is FAIL if any fail finding,
    GAPS if any gap finding, else PASS.
    """
    findings = []
    events = []
    with open(path, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            findings.append(("fail", f"line {lineno}: not valid JSON"))
            continue
        if not isinstance(event, dict):
            findings.append(("fail", f"line {lineno}: event is not an object"))
            continue
        missing = [f for f in REQUIRED_FIELDS if not event.get(f)]
        if missing:
            findings.append(("fail", "line %d: missing %s"
                             % (lineno, ", ".join(missing))))
            continue
        events.append(event)
        for secret in find_secrets(str(event.get("note", ""))):
            findings.append(("fail", "line %d: %s in note" % (lineno, secret)))
        for secret in find_secrets(str(event.get("ref", ""))):
            findings.append(("fail", "line %d: %s in ref" % (lineno, secret)))
        if not str(event.get("ref", "")).strip():
            findings.append(("gap", "line %d: event has no evidence ref"
                             % lineno))
    steps = {}
    prev_ts = None
    out_of_order = False
    for event in events:
        steps.setdefault(event["step_id"], set()).add(event.get("modality", ""))
        if prev_ts is not None and str(event["ts"]) < str(prev_ts):
            out_of_order = True
        prev_ts = str(event["ts"])
    if out_of_order:
        findings.append(("gap", "timestamps run out of order"))
    single_modality_sends = sorted(
        step for step, mods in steps.items()
        if len(mods) < 2 and any(e["step_id"] == step and e.get("kind") == "send"
                                for e in events))
    for step in single_modality_sends:
        findings.append(("gap", "step %s: irreversible send proven by a "
                         "single modality" % step))
    verdict = "FAIL" if any(s == "fail" for s, _ in findings) else \
        "GAPS" if findings else "PASS"
    return {
        "file": os.path.basename(path),
        "events": len(events),
        "steps": len(steps),
        "missing_refs": sum(1 for s, m in findings
                            if s == "gap" and "no evidence ref" in m),
        "single_modality_sends": len(single_modality_sends),
        "secrets": sum(1 for s, _ in findings if s == "fail"
                       and (" in note" in _ or " in ref" in _)),
        "findings": findings,
        "verdict": verdict,
    }


def audit_dir(directory, recursive=False):
    """Audit every ``*.jsonl`` trace in ``directory``.

    Returns ``(results, overall_verdict)`` or ``None`` when the
    directory holds no trace files.
    """
    trace_files = []
    if recursive:
        for root, _, names in os.walk(directory):
            trace_files.extend(os.path.join(root, n) for n in names
                               if n.endswith(".jsonl"))
    else:
        trace_files = [os.path.join(directory, n)
                       for n in sorted(os.listdir(directory))
                       if n.endswith(".jsonl")]
    if not trace_files:
        return None
    results = [audit_trace(p) for p in sorted(trace_files)]
    if any(r["verdict"] == "FAIL" for r in results):
        overall = "FAIL"
    elif any(r["verdict"] == "GAPS" for r in results):
        overall = "GAPS"
    else:
        overall = "PASS"
    return results, overall


def format_report(results, overall):
    lines = ["%-28s %6s %5s %7s %6s %7s  %s" % (
        "trace", "events", "steps", "no-ref", "1-mod", "secrets", "verdict")]
    for r in results:
        lines.append("%-28s %6d %5d %7d %6d %7d  %s" % (
            r["file"], r["events"], r["steps"], r["missing_refs"],
            r["single_modality_sends"], r["secrets"], r["verdict"]))
        for severity, message in r["findings"]:
            lines.append("    [%s] %s" % (severity.upper(), message))
    lines.append("overall: %s (%d trace%s: %d PASS, %d GAPS, %d FAIL)" % (
        overall, len(results), "" if len(results) == 1 else "s",
        sum(1 for r in results if r["verdict"] == "PASS"),
        sum(1 for r in results if r["verdict"] == "GAPS"),
        sum(1 for r in results if r["verdict"] == "FAIL")))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit approval traces: evidence refs, two-modality "
                    "proof for irreversible steps, secrets, and file health.")
    parser.add_argument("dir", help="directory holding *.jsonl traces")
    parser.add_argument("--recursive", action="store_true",
                        help="also audit traces in subdirectories")
    parser.add_argument("--strict", action="store_true",
                        help="treat GAPS as FAIL (exit 3)")
    parser.add_argument("--json", action="store_true",
                        help="print the audit as JSON")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.dir):
        print("error: not a directory: %s" % args.dir, file=sys.stderr)
        return 3
    audited = audit_dir(args.dir, recursive=args.recursive)
    if audited is None:
        print("error: no *.jsonl traces in %s" % args.dir, file=sys.stderr)
        return 3
    results, overall = audited
    if args.json:
        print(json.dumps({"overall": overall, "traces": [
            {k: v for k, v in r.items()} for r in results]}, indent=2))
    else:
        print(format_report(results, overall))
    if overall == "FAIL":
        return 3
    if overall == "GAPS":
        return 3 if args.strict else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
