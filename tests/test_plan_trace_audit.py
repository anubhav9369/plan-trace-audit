"""Tests for plan_trace_audit.py — 12 tests, stdlib only."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import plan_trace_audit as pta


def write_trace(directory, name, lines, subdir=None):
    target = os.path.join(directory, subdir) if subdir else directory
    os.makedirs(target, exist_ok=True)
    path = os.path.join(target, name)
    with open(path, "w", encoding="utf-8") as f:
        for line in lines:
            f.write(line if isinstance(line, str) else json.dumps(line))
            f.write("\n")
    return path


def event(step, ts, modality="text", kind="note", ref="evidence/x.png", note=""):
    return {"step_id": step, "ts": ts, "modality": modality,
            "kind": kind, "ref": ref, "note": note}


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_trace_passes(self):
        write_trace(self.dir, "clean.jsonl", [
            event("s1", "2026-12-05T09:00:00Z", kind="approve",
                  note="Approved the refund"),
            event("s2", "2026-12-05T09:01:00Z", modality="image",
                  kind="approve", note="Screenshot of the approval"),
            event("s3", "2026-12-05T09:02:00Z", kind="send",
                  note="Refund sent"),
            event("s3", "2026-12-05T09:03:00Z", modality="audio",
                  kind="send", note="Voice note confirming the send"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "clean.jsonl"))
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["events"], 4)
        self.assertEqual(result["steps"], 3)
        self.assertEqual(result["findings"], [])

    def test_missing_ref_is_gaps(self):
        write_trace(self.dir, "gappy.jsonl", [
            event("s1", "2026-12-05T09:00:00Z", ref="",
                  note="Approved, no evidence attached"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "gappy.jsonl"))
        self.assertEqual(result["verdict"], "GAPS")
        self.assertEqual(result["missing_refs"], 1)

    def test_single_modality_send_is_gaps(self):
        write_trace(self.dir, "send.jsonl", [
            event("s1", "2026-12-05T09:00:00Z", kind="send",
                  note="Deploy sent to production"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "send.jsonl"))
        self.assertEqual(result["verdict"], "GAPS")
        self.assertEqual(result["single_modality_sends"], 1)
        self.assertTrue(any("single modality" in m for _, m in result["findings"]))

    def test_email_in_note_is_fail(self):
        write_trace(self.dir, "email.jsonl", [
            event("s1", "2026-12-05T09:00:00Z",
                  note="Ping anubhav@example.com about the refund"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "email.jsonl"))
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["secrets"], 1)

    def test_token_in_ref_is_fail(self):
        write_trace(self.dir, "token.jsonl", [
            event("s1", "2026-12-05T09:00:00Z",
                  ref="https://api.example.com/?token=ghp_abcdefghij1234567890",
                  note="Called the API"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "token.jsonl"))
        self.assertEqual(result["verdict"], "FAIL")

    def test_credential_url_is_fail(self):
        write_trace(self.dir, "url.jsonl", [
            event("s1", "2026-12-05T09:00:00Z",
                  note="Fetched https://user:hunter2@example.com/data"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "url.jsonl"))
        self.assertEqual(result["verdict"], "FAIL")

    def test_malformed_json_is_fail(self):
        write_trace(self.dir, "broken.jsonl", [
            '{"step_id": "s1", "ts": "2026-12-05T09:00:00Z"',
            event("s2", "2026-12-05T09:01:00Z"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "broken.jsonl"))
        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(any("not valid JSON" in m for _, m in result["findings"]))

    def test_missing_required_field_is_fail(self):
        write_trace(self.dir, "nofield.jsonl", [
            {"step_id": "s1", "modality": "text", "kind": "note"},
        ])
        result = pta.audit_trace(os.path.join(self.dir, "nofield.jsonl"))
        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(any("missing ts" in m for _, m in result["findings"]))

    def test_out_of_order_timestamps_is_gaps(self):
        write_trace(self.dir, "order.jsonl", [
            event("s1", "2026-12-05T09:05:00Z"),
            event("s2", "2026-12-05T09:00:00Z"),
        ])
        result = pta.audit_trace(os.path.join(self.dir, "order.jsonl"))
        self.assertEqual(result["verdict"], "GAPS")
        self.assertTrue(any("out of order" in m for _, m in result["findings"]))

    def test_audit_dir_overall_verdict_and_empty(self):
        write_trace(self.dir, "a.jsonl", [event("s1", "2026-12-05T09:00:00Z")])
        write_trace(self.dir, "b.jsonl", [
            event("s1", "2026-12-05T09:00:00Z", ref="")])
        results, overall = pta.audit_dir(self.dir)
        self.assertEqual(overall, "GAPS")
        self.assertEqual([r["file"] for r in results], ["a.jsonl", "b.jsonl"])
        self.assertIsNone(pta.audit_dir(tempfile.mkdtemp()))

    def test_main_exit_codes_and_strict(self):
        write_trace(self.dir, "gappy.jsonl", [
            event("s1", "2026-12-05T09:00:00Z", ref="")])
        self.assertEqual(pta.main([self.dir]), 1)
        self.assertEqual(pta.main([self.dir, "--strict"]), 3)
        self.assertEqual(pta.main(["/does/not/exist"]), 3)

    def test_main_json_output(self):
        write_trace(self.dir, "clean.jsonl", [
            event("s1", "2026-12-05T09:00:00Z", kind="approve")])
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = pta.main([self.dir, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["overall"], "PASS")
        self.assertEqual(payload["traces"][0]["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
