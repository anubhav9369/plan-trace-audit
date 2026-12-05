# plan-trace-audit

Audit a directory of approval traces before sharing or signing off —
one verdict per trace: **PASS / GAPS / FAIL**.

A trace is one run of an InspectablePlan (the `trace.jsonl` format from
[`plan-trace`](https://github.com/anubhav9369/plan-trace): one JSON event
per line with `step_id`, `ts`, `modality`, `kind`, `ref`, `note`).

## What it checks

| Check | Verdict |
|---|---|
| Malformed JSON lines, or events missing `step_id` / `ts` | FAIL |
| Secrets in `note` or `ref` — emails, phone-like digit runs, `sk-` / `ghp_` / `gho_` / `github_pat_` / `AKIA` / `xox` tokens, `api_key=` / `token=` / `password=` assignments, credential URLs | FAIL |
| Events with an empty evidence `ref` | GAPS |
| Irreversible (`send`) steps proven by a single modality | GAPS |
| Timestamps running out of order | GAPS |

## Usage

```bash
python3 plan_trace_audit.py <dir> [--recursive] [--strict] [--json]
```

Exit codes: `0` = every trace PASS, `1` = at least one trace has GAPS
(`--strict` turns this into `3`), `3` = at least one trace FAIL, or
invalid input (missing directory, no trace files).

## Example

```bash
python3 plan_trace_audit.py examples/traces
# trace                        events steps  no-ref  1-mod secrets  verdict
# clean-trace.jsonl                 4     3       0      0       0  PASS
# gappy-trace.jsonl                 3     3       1      1       1  FAIL
#     [GAP] line 1: event has no evidence ref
#     [FAIL] line 3: email in note
#     [GAP] timestamps run out of order
#     [GAP] step s2: irreversible send proven by a single modality
# overall: FAIL (2 traces: 1 PASS, 0 GAPS, 1 FAIL)
```

The clean trace passes: its irreversible send step is proven by both a
text receipt and an audio confirmation. The gappy trace fails: an
approval with no evidence, an email left in a note, out-of-order
timestamps, and a production send proven by text alone.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Part of the Week 4 multimodal-tracing toolset for BRJP26100123 —
Building Trustworthy AI Systems through Explainability and
Human-in-the-Loop Control (BITS-RMIT). Stdlib only, no dependencies.
