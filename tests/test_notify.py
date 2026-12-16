"""Run: python tests/test_notify.py

The webhook alert: a summary that never carries the report, sent only to
https, or to plain http on this machine.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from drift.notify import NotifyError, send, summary, url_allowed

FAILED = {"device_id": "192.168.1.20", "seen": True, "status": "fail",
          "observed_domains": ["cloud.camvendor.example", "evil.example"], "direct_ips": ["45.33.32.156"],
          "unexpected_domains": ["evil.example"], "unexpected_ips": ["45.33.32.156"]}
# A bystander caught in a shared-network capture: its browsing is in the report, never in an alert.
BYSTANDER = {"device_id": "192.168.1.30", "seen": True, "status": "unverified",
             "observed_domains": ["clinic-appointments.example", "bank.example"], "direct_ips": [],
             "unexpected_domains": [], "unexpected_ips": []}
UNSEEN = {"device_id": "aa:bb:cc:dd:ee:ff", "seen": False, "status": "unverified", "observed_domains": [],
          "direct_ips": [], "unexpected_domains": [], "unexpected_ips": []}
PASSED = {"device_id": "192.168.1.40", "seen": True, "status": "pass", "observed_domains": ["vendor.example"],
          "direct_ips": [], "unexpected_domains": [], "unexpected_ips": []}


def urllib_opener():
    """The real urlopen: these URLs fail while the request is built, before any connection."""
    import urllib.request
    return urllib.request.urlopen


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def post(results, url="https://hooks.example/abc"):
    """The request bodies send() would have POSTed."""
    sent = []

    def opener(request, timeout):
        sent.append(json.loads(request.data))
        return Response(b"ok")

    with mock.patch.dict(os.environ, {"DRIFT_TEST_HOOK": url}):
        send(results, "DRIFT_TEST_HOOK", opener=opener)
    return sent


class TestSummary(unittest.TestCase):
    def test_the_headline_never_calls_unverified_a_pass(self):
        self.assertTrue(summary([PASSED]).startswith("drift PASS: all 1 device(s)"))
        text = summary([PASSED, UNSEEN])
        self.assertTrue(text.startswith("drift UNVERIFIED: no device failed, but 1 of 2 could not be checked"))
        self.assertIn("1 declared device(s) never appeared in the traffic", text)
        self.assertTrue(summary([]).startswith("drift UNVERIFIED"))

    def test_a_failure_names_its_unexpected_destinations(self):
        text = summary([FAILED, BYSTANDER])
        self.assertIn("192.168.1.20: evil.example, 45.33.32.156", text)
        self.assertIn("1 device(s) had no claims", text)


class TestSend(unittest.TestCase):
    def test_one_summary_slack_and_discord_both_read(self):
        sent = post([FAILED, BYSTANDER])
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["text"], sent[0]["content"])
        self.assertEqual((sent[0]["status"], sent[0]["failed"]), ("fail", ["192.168.1.20"]))

    def test_the_payload_is_a_summary_never_the_report(self):
        body = post([FAILED, BYSTANDER, PASSED])[0]
        self.assertEqual(set(body), {"text", "content", "status", "failed"})
        posted = json.dumps(body)
        for domain in BYSTANDER["observed_domains"] + PASSED["observed_domains"] + ["cloud.camvendor.example"]:
            self.assertNotIn(domain, posted)

    def test_a_refused_url_is_never_contacted_or_echoed(self):
        opener = mock.Mock()
        url = "http://localhost.evil.example/hook"
        with mock.patch.dict(os.environ, {"DRIFT_TEST_HOOK": url}), \
                self.assertRaises(NotifyError) as caught:
            send([FAILED], "DRIFT_TEST_HOOK", opener=opener)
        opener.assert_not_called()
        self.assertNotIn(url, str(caught.exception))

    def test_an_unset_variable_is_a_clear_error(self):
        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(NotifyError, "is not set"):
            send([FAILED], "DRIFT_TEST_HOOK", opener=mock.Mock())

    def test_errors_outside_urllib_never_escape_or_echo_the_url(self):
        """http.client raises its own types, and their messages quote the
        URL: credentials before the host, a space in the path, a response
        cut short. Each is a NotifyError naming only its type."""
        import http.client

        def cut_short(request, timeout):
            raise http.client.IncompleteRead(b"partial")
        for url, opener in (("https://bot:s3cr3t@hooks.example/hook", urllib_opener()),
                            ("https://hooks.example/a path/s3cr3t", urllib_opener()),
                            ("https://hooks.example/s3cr3t", cut_short)):
            with mock.patch.dict(os.environ, {"DRIFT_TEST_HOOK": url}), \
                    self.assertRaises(NotifyError, msg=url) as caught:
                send([FAILED], "DRIFT_TEST_HOOK", opener=opener)
            self.assertNotIn("s3cr3t", str(caught.exception))
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)

    def test_a_webhook_that_refuses_is_an_error_without_the_url(self):
        def opener(request, timeout):
            raise OSError("connection refused")
        with mock.patch.dict(os.environ, {"DRIFT_TEST_HOOK": "https://hooks.example/secret-token"}), \
                self.assertRaises(NotifyError) as caught:
            send([FAILED], "DRIFT_TEST_HOOK", opener=opener)
        self.assertNotIn("secret-token", str(caught.exception))


class TestUrl(unittest.TestCase):
    def test_https_anywhere_and_plain_http_only_to_this_machine(self):
        for url in ("https://hooks.slack.com/services/T0/B0/x", "https://discord.com/api/webhooks/1/x",
                    "HTTPS://hooks.example/x", "http://localhost:8080/hook", "http://127.0.0.1/hook",
                    "http://127.8.9.10/hook", "http://[::1]:9000/hook"):
            self.assertTrue(url_allowed(url), url)

    def test_the_host_is_parsed_not_prefix_matched(self):
        for url in ("http://localhost.evil.example/hook", "http://127.0.0.1.evil.example/hook",
                    "http://localhost@evil.example/hook", "http://evil.example/#@localhost",
                    "http://evil.example/http://localhost", "http://hooks.example/x", "http://[::1/hook",
                    "ftp://localhost/hook", "https:///no-host", "localhost:8080", ""):
            self.assertFalse(url_allowed(url), url)


if __name__ == "__main__":
    unittest.main()
