"""Regression tests for the attacks found by the independent code review of 2026-11-28 (R0 to R4)."""
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.request
import urllib.error

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from verdict0 import trace as tracemod  # noqa: E402
from verdict0.killswitch import KillSwitch  # noqa: E402
from verdict0.monitor import LiveState, serve_dashboard  # noqa: E402
from verdict0.policy import Policy  # noqa: E402
from verdict0.tools import MAX_FILE_BYTES, Sandbox, ToolError, _ics, _short  # noqa: E402


class ReviewAttacks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_r0_no_field_can_inject_an_ics_line(self):
        evil = "x\r\nBEGIN:VEVENT\r\nSUMMARY:pwned"
        ics = _ics([{"date": "2027-01-15", "title": evil, "status": evil, "source": evil}])
        lines = ics.split("\r\n")
        self.assertEqual(sum(1 for ln in lines if ln == "BEGIN:VEVENT"), 1)
        self.assertFalse(any(ln.startswith("SUMMARY:pwned") for ln in lines))

    def test_r1_url_path_is_not_a_data_channel(self):
        p = Policy(sandbox_root=os.path.join(self.tmp, "sb"), source_roots=[self.tmp])
        p.egress_allow |= {"example.org"}
        ok = p.check("fetch_url", {"url": "https://example.org/call/2027-grant.html"})
        self.assertTrue(ok.allowed, ok)
        for url, rule in [("https://example.org/" + "a" * 200, "URL_PATH_DENIED"),
                          ("https://example.org/AKIA%20secret!{x}", "URL_PATH_DENIED"),
                          ("https://example.org:8443/call.html", "URL_PORT_DENIED")]:
            d = p.check("fetch_url", {"url": url})
            self.assertFalse(d.allowed, url)
            self.assertEqual(d.rule, rule, url)

    def test_r2_source_text_and_learned_secrets_stay_out_of_the_trace(self):
        self.assertEqual(_short({"text": "sk-short-secret"})["text"], "<15 chars>")
        kill = KillSwitch()
        sb = Sandbox(os.path.join(self.tmp, "sb"), kill)
        tr = tracemod.Trace(os.path.join(self.tmp, "trace.jsonl"), "t")
        tr.redactor = sb.redact
        sb.secrets.add("hunter2-very-secret")
        tr.emit("decision", summary="evidence: password is hunter2-very-secret")
        tr.close()
        raw = open(os.path.join(self.tmp, "trace.jsonl"), encoding="utf-8").read()
        self.assertNotIn("hunter2-very-secret", raw)
        self.assertIn("[REDACTED]", raw)

    def test_r3_every_sandbox_write_is_bounded(self):
        sb = Sandbox(os.path.join(self.tmp, "sb"), KillSwitch())
        with self.assertRaises(ToolError):
            sb.write("big.json", "x" * (MAX_FILE_BYTES + 1))
        self.assertEqual(sb.writes, [])

    def test_r4_stop_refuses_a_cross_site_page(self):
        kill = KillSwitch()
        srv = serve_dashboard(LiveState(lambda: None), kill, 0)
        port = srv.server_address[1]
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/stop", data=b"", method="POST",
                                         headers={"Origin": "https://evil.example"})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(cm.exception.code, 403)
            self.assertFalse(kill.is_stopped)
            own = urllib.request.Request(f"http://127.0.0.1:{port}/stop", data=b"", method="POST",
                                         headers={"Origin": f"http://127.0.0.1:{port}"})
            self.assertEqual(urllib.request.urlopen(own, timeout=5).status, 200)
            self.assertTrue(kill.is_stopped)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
