"""Run: python tests/test_check.py"""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from drift.check import FAIL, PASS, UNVERIFIED, check_device, check_pcap, overall


class TestCheckDevice(unittest.TestCase):
    def test_no_claims_is_unverified_never_a_silent_pass(self):
        r = check_device("10.0.0.5", {"dns": ["vendor.com"], "http": []}, claims=None)
        self.assertEqual(r["status"], UNVERIFIED)

    def test_an_undeclared_devices_observed_domains_still_appear_in_the_report(self):
        """Privacy-relevant, documented in README: a device with no claims
        entry (a housemate's phone caught in a shared-network capture, not
        just an undeclared IoT device) still gets its full domain list
        included in the output -- 'unverified' doesn't mean 'omitted'."""
        r = check_device("10.0.0.9", {"dns": ["some-random-site.example"], "http": []}, claims=None)
        self.assertEqual(r["observed_domains"], ["some-random-site.example"])

    def test_only_declared_domains_is_pass(self):
        claims = {"name": "bulb", "allowed_domains": ["vendor.com"]}
        r = check_device("10.0.0.5", {"dns": ["vendor.com"], "http": []}, claims)
        self.assertEqual(r["status"], PASS)

    def test_an_undeclared_domain_is_fail_and_named(self):
        claims = {"name": "bulb", "allowed_domains": ["vendor.com"]}
        r = check_device("10.0.0.5", {"dns": ["vendor.com", "ads.example.com"], "http": []}, claims)
        self.assertEqual(r["status"], FAIL)
        self.assertIn("ads.example.com", r["unexpected_domains"])
        self.assertIn("ads.example.com", r["detail"])

    def test_dns_and_http_observations_are_merged_and_deduplicated(self):
        claims = {"name": "bulb", "allowed_domains": ["vendor.com"]}
        r = check_device("10.0.0.5", {"dns": ["vendor.com"], "http": ["vendor.com"]}, claims)
        self.assertEqual(r["observed_domains"], ["vendor.com"])

    def test_wildcard_entry_covers_subdomains_at_any_depth(self):
        claims = {"name": "cam", "allowed_domains": ["*.amazonaws.com"]}
        obs = {"dns": ["s3.us-east-1.amazonaws.com", "iot.amazonaws.com"], "http": []}
        self.assertEqual(check_device("d", obs, claims)["status"], PASS)

    def test_wildcard_does_not_cover_the_apex_or_lookalike_domains(self):
        claims = {"name": "cam", "allowed_domains": ["*.amazonaws.com"]}
        for domain in ("amazonaws.com", "evilamazonaws.com", "amazonaws.com.evil.net"):
            r = check_device("d", {"dns": [domain], "http": []}, claims)
            self.assertEqual(r["status"], FAIL, domain)

    def test_plain_entry_is_exact_and_never_covers_subdomains(self):
        claims = {"name": "cam", "allowed_domains": ["vendor.example.com"]}
        r = check_device("d", {"dns": ["telemetry.vendor.example.com"], "http": []}, claims)
        self.assertEqual(r["status"], FAIL)

    def test_case_and_trailing_dot_do_not_cause_a_false_mismatch(self):
        claims = {"name": "bulb", "allowed_domains": ["vendor.com"]}
        r = check_device("10.0.0.5", {"dns": ["Vendor.com."], "http": []}, claims)
        self.assertEqual(r["status"], PASS)

    def test_no_observations_at_all_with_claims_is_a_clean_pass(self):
        claims = {"name": "bulb", "allowed_domains": ["vendor.com"]}
        r = check_device("10.0.0.5", {"dns": [], "http": []}, claims)
        self.assertEqual(r["status"], PASS)
        self.assertEqual(r["observed_domains"], [])


class TestCheckPcap(unittest.TestCase):
    def test_multiple_devices_evaluated_independently_and_sorted(self):
        observed = {
            "10.0.0.2": {"dns": ["ads.example.com"], "http": []},
            "10.0.0.1": {"dns": ["vendor.com"], "http": []},
        }
        claims = {"10.0.0.1": {"name": "a", "allowed_domains": ["vendor.com"]}}
        results = check_pcap(observed, claims)
        self.assertEqual([r["device_id"] for r in results], ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(results[0]["status"], PASS)
        self.assertEqual(results[1]["status"], UNVERIFIED)  # 10.0.0.2 has no claims entry

    def test_a_declared_device_the_traffic_never_shows_is_unverified(self):
        """A mistyped MAC, or a capture taken on the wrong interface, must
        not read as a clean pass."""
        observed = {"10.0.0.1": {"mac": "aa:bb:cc:00:00:01", "dns": ["vendor.com"], "http": []}}
        claims = {"10.0.0.1": {"name": "bulb", "allowed_domains": ["vendor.com"]},
                  "aa:bb:cc:00:00:99": {"name": "camera", "allowed_domains": []}}
        results = check_pcap(observed, claims)
        self.assertEqual([(r["device_id"], r["seen"], r["status"]) for r in results],
                         [("10.0.0.1", True, PASS), ("aa:bb:cc:00:00:99", False, UNVERIFIED)])
        self.assertIn("'camera' is declared but never appeared", results[1]["detail"])

    def test_an_address_and_a_mac_claiming_one_device_is_unverified_not_a_guess(self):
        """The camera (claimed by MAC) took over the bulb's old lease (claimed
        by IP). Checking it against either entry alone could pass it on the
        wrong allow-list; neither entry is reported unseen either."""
        observed = {"10.0.0.50": {"mac": "aa:bb:cc:00:00:01", "dns": ["vendor.com"], "http": []}}
        claims = {"10.0.0.50": {"name": "bulb", "allowed_domains": ["vendor.com"]},
                  "aa:bb:cc:00:00:01": {"name": "camera", "allowed_domains": ["cam.example"]}}
        results = check_pcap(observed, claims)
        self.assertEqual([(r["device_id"], r["status"]) for r in results], [("10.0.0.50", UNVERIFIED)])
        self.assertIn("matches 'bulb' and its MAC matches 'camera'", results[0]["detail"])
        self.assertEqual(overall(results), UNVERIFIED)

    def test_nothing_observed_reports_every_declared_device(self):
        claims = {"10.0.0.1": {"name": "a", "allowed_domains": []}, "10.0.0.2": {"name": "b", "allowed_domains": []}}
        self.assertEqual([r["status"] for r in check_pcap({}, claims)], [UNVERIFIED, UNVERIFIED])


class TestOverall(unittest.TestCase):
    def test_fail_outranks_unverified_which_outranks_pass(self):
        def results(*statuses):
            return [{"status": s} for s in statuses]
        self.assertEqual(overall(results(PASS, PASS)), PASS)
        self.assertEqual(overall(results(PASS, UNVERIFIED)), UNVERIFIED)
        self.assertEqual(overall(results(UNVERIFIED, FAIL, PASS)), FAIL)

    def test_nothing_checked_is_unverified_never_a_pass(self):
        self.assertEqual(overall([]), UNVERIFIED)


if __name__ == "__main__":
    unittest.main()
