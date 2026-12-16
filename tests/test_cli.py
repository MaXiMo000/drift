"""Run: python tests/test_cli.py

Exercises the real CLI entry point against the real pcap fixture (see
test_pcap.py's docstring for its provenance) -- not a mocked
extract_domains().
"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from drift.cli import main
from drift.notify import NotifyError

FIXTURE = str(pathlib.Path(__file__).parent / "fixtures" / "http.cap")
DEVICE = "145.254.160.237"


def run(*argv):
    """(exit code, stdout, stderr) of the real entry point."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.claims_path = pathlib.Path(self.tmp.name) / "claims.yaml"

    def tearDown(self):
        self.tmp.cleanup()

    def test_real_pcap_with_an_undeclared_domain_fails(self):
        self.claims_path.write_text(
            "devices:\n"
            "  - id: '145.254.160.237'\n"
            "    name: test workstation\n"
            "    allowed_domains: [www.ethereal.com]\n"
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["check", FIXTURE, str(self.claims_path)])
        self.assertEqual(code, 1)
        self.assertIn("pagead2.googlesyndication.com", buf.getvalue())
        self.assertIn("[XX]", buf.getvalue())

    def test_real_pcap_with_both_domains_declared_passes(self):
        self.claims_path.write_text(
            "devices:\n"
            "  - id: '145.254.160.237'\n"
            "    allowed_domains: [www.ethereal.com, pagead2.googlesyndication.com]\n"
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["check", FIXTURE, str(self.claims_path)])
        self.assertEqual(code, 0)
        self.assertIn("1/1 pass", buf.getvalue())

    def test_an_unclaimed_device_and_an_unseen_one_are_unverified_and_exit_2(self):
        self.claims_path.write_text("devices:\n  - id: '10.0.0.99'\n    name: bulb\n    allowed_domains: []\n")
        code, out, _ = run("check", FIXTURE, str(self.claims_path))
        self.assertEqual(code, 2)
        self.assertIn(f"[??] {DEVICE}: no claims recorded", out)
        self.assertIn("[??] 10.0.0.99: 'bulb' is declared but never appeared", out)
        self.assertIn("0/2 pass, 2 unverified", out)

    def test_allow_unverified_exits_0_when_nothing_failed(self):
        self.claims_path.write_text("devices:\n  - id: '10.0.0.99'\n    allowed_domains: []\n")
        code, out, _ = run("check", FIXTURE, str(self.claims_path), "--allow-unverified")
        self.assertEqual(code, 0)
        self.assertIn("2 unverified", out)  # the report still says so

    def test_a_mistyped_mac_is_reported_not_a_silent_pass(self):
        self.claims_path.write_text(
            "devices:\n"
            f"  - id: '{DEVICE}'\n    allowed_domains: [www.ethereal.com, pagead2.googlesyndication.com]\n"
            "  - id: 'aa:bb:cc:dd:ee:f0'\n    name: camera\n    allowed_domains: []\n")
        code, out, _ = run("check", FIXTURE, str(self.claims_path))
        self.assertEqual(code, 2)
        self.assertIn("[OK] 145.254.160.237", out)
        self.assertIn("[??] aa:bb:cc:dd:ee:f0: 'camera' is declared but never appeared", out)

    def test_a_capture_with_no_packets_is_unverified_not_a_pass(self):
        from scapy.all import wrpcap
        empty = pathlib.Path(self.tmp.name) / "empty.pcap"
        wrpcap(str(empty), [], linktype=1)  # Ethernet, as a real empty capture file says
        self.claims_path.write_text(f"devices:\n  - id: '{DEVICE}'\n    allowed_domains: [www.ethereal.com]\n")
        code, out, _ = run("check", str(empty), str(self.claims_path))
        self.assertEqual(code, 2)
        self.assertIn("0/1 pass, 1 unverified", out)

    def test_a_fail_outranks_unverified(self):
        self.claims_path.write_text(
            "devices:\n"
            f"  - id: '{DEVICE}'\n    allowed_domains: [www.ethereal.com]\n"
            "  - id: '10.0.0.99'\n    allowed_domains: []\n")
        code, out, _ = run("check", FIXTURE, str(self.claims_path), "--allow-unverified")
        self.assertEqual(code, 1)
        self.assertIn("0/2 pass, 1 fail, 1 unverified", out)

    def test_missing_pcap_is_a_clean_error_not_a_traceback(self):
        self.claims_path.write_text("devices:\n  - id: x\n    allowed_domains: []\n")
        code, _, err = run("check", "/no/such/file.pcap", str(self.claims_path))
        self.assertEqual(code, 2)  # could not run: never a pass, never a device failure
        self.assertIn("drift: could not read", err)

    def test_bad_claims_file_is_a_clean_error_not_a_traceback(self):
        self.claims_path.write_text("not: a valid claims file\n")
        code, _, err = run("check", FIXTURE, str(self.claims_path))
        self.assertEqual(code, 2)
        self.assertIn("drift:", err)

    def test_not_actually_a_pcap_file_is_a_clean_error(self):
        bad_pcap = pathlib.Path(self.tmp.name) / "not_a_pcap.pcap"
        bad_pcap.write_text("this is definitely not packet capture data")
        self.claims_path.write_text("devices:\n  - id: x\n    allowed_domains: []\n")
        code, _, err = run("check", str(bad_pcap), str(self.claims_path))
        self.assertEqual(code, 2)
        self.assertIn("drift: could not parse", err)

    def test_allow_unverified_never_covers_a_run_that_could_not_happen(self):
        self.claims_path.write_text("devices:\n  - id: x\n    allowed_domains: []\n")
        code, _, _ = run("check", "/no/such/file.pcap", str(self.claims_path), "--allow-unverified")
        self.assertEqual(code, 2)

    def test_json_flag_prints_the_full_report(self):
        self.claims_path.write_text(
            "devices:\n  - id: '145.254.160.237'\n    allowed_domains: [www.ethereal.com]\n"
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["check", FIXTURE, str(self.claims_path), "--json"])
        report = json.loads(buf.getvalue())
        self.assertEqual(report[0]["status"], "fail")


class TestNotifyWhen(unittest.TestCase):
    """An alert goes out whenever the run does not pass: a dead capture
    must reach the person relying on alerts, not only a device failure."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.claims = pathlib.Path(self.tmp.name) / "claims.yaml"

    def tearDown(self):
        self.tmp.cleanup()

    BOTH = "www.ethereal.com, pagead2.googlesyndication.com"   # everything the device did

    def check(self, allowed, *flags, unseen_device=False, send_effect=None):
        text = f"devices:\n  - id: '{DEVICE}'\n    allowed_domains: [{allowed}]\n"
        if unseen_device:
            text += "  - id: '10.0.0.99'\n    allowed_domains: []\n"
        self.claims.write_text(text)
        with mock.patch("drift.cli.send", side_effect=send_effect) as send:
            code, _, err = run("check", FIXTURE, str(self.claims), "--notify", "HOOK", *flags)
        return code, send.call_count, err

    def test_a_pass_sends_nothing_unless_always(self):
        self.assertEqual(self.check(self.BOTH)[:2], (0, 0))
        self.assertEqual(self.check(self.BOTH, "--notify-on", "always")[:2], (0, 1))

    def test_unverified_and_fail_both_send(self):
        self.assertEqual(self.check(self.BOTH, unseen_device=True)[:2], (2, 1))
        self.assertEqual(self.check("www.ethereal.com")[:2], (1, 1))

    def test_allowed_unverified_is_a_pass_and_sends_nothing(self):
        self.assertEqual(self.check(self.BOTH, "--allow-unverified", unseen_device=True)[:2], (0, 0))

    def test_a_failed_alert_never_hides_a_failed_device(self):
        code, _, err = self.check("www.ethereal.com", send_effect=NotifyError("$HOOK is not set"))
        self.assertEqual(code, 1)
        self.assertIn("$HOOK is not set", err)
        code, _, _ = self.check(self.BOTH, "--notify-on", "always", send_effect=NotifyError("refused"))
        self.assertEqual(code, 2)  # the check passed, but what was asked for did not happen


if __name__ == "__main__":
    unittest.main()
