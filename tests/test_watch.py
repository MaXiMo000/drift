"""Run: python tests/test_watch.py

`drift watch`'s loop, fed the real packets of tests/fixtures/http.cap one
window at a time through a stand-in for scapy's sniff().
"""
from __future__ import annotations

import contextlib
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from drift.check import FAIL, PASS, UNVERIFIED
from drift.cli import main
from drift.pcap import _MAX_PENDING_FLOWS, Extractor, Recent
from drift.watch import CaptureError, watch

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "http.cap"
DEVICE = "145.254.160.237"


def _packets():
    from scapy.all import rdpcap
    return list(rdpcap(str(FIXTURE)))


def replaying(windows):
    """A sniff() that delivers one list of packets per call."""
    windows = iter(windows)

    def sniff(iface, prn, store, timeout, chainCC):
        for pkt in next(windows, []):
            prn(pkt)
    return sniff


def claims(allowed):
    return {DEVICE: {"name": "test workstation", "allowed_domains": allowed, "allowed_ips": []}}


def captured(pkts):
    """Packets as a capture gives them back, with every field on the wire filled in."""
    from scapy.all import rdpcap, wrpcap
    with tempfile.TemporaryDirectory() as d:
        path = str(pathlib.Path(d) / "c.pcap")
        wrpcap(path, pkts)
        return list(rdpcap(path))


def lookup(name, addr):
    from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, Ether
    return Ether(src="11:22:33:44:55:66", dst=DEVICE_MAC) / IP(src="10.0.0.254", dst=DEVICE) \
        / UDP(sport=53, dport=5353) / DNS(id=1, qr=1, qd=DNSQR(qname=name),
                                          an=DNSRR(rrname=name, type="A", rdata=addr))


def query(name):
    from scapy.all import DNS, DNSQR, IP, UDP, Ether
    return Ether(src=DEVICE_MAC, dst="11:22:33:44:55:66") / IP(src=DEVICE, dst="10.0.0.254") \
        / UDP(sport=5353, dport=53) / DNS(id=1, qr=0, qd=DNSQR(qname=name))


def syn(dst, sport=50000):
    from scapy.all import IP, TCP, Ether
    return Ether(src=DEVICE_MAC, dst="11:22:33:44:55:66") / IP(src=DEVICE, dst=dst) \
        / TCP(sport=sport, dport=443, flags="S")


DEVICE_MAC = "00:11:22:33:44:55"


class TestWatch(unittest.TestCase):
    def run_watch(self, claims_, windows, rounds):
        lines = []
        status = watch(claims_, iface="test0", window=1, rounds=rounds, out=lines.append,
                       sniff=replaying(windows), clock=lambda fmt: "12:00:00")
        return status, lines

    def test_a_violation_is_reported_once_not_every_window(self):
        packets = _packets()
        status, lines = self.run_watch(claims(["www.ethereal.com"]), [packets, packets, []], rounds=3)
        self.assertEqual(status, FAIL)
        self.assertEqual(lines, ["12:00:00 [XX] 145.254.160.237: contacted pagead2.googlesyndication.com, "
                                 "outside its declared allow-list"])

    def test_evidence_accumulates_across_windows(self):
        packets = _packets()
        half = len(packets) // 2
        status, lines = self.run_watch(claims(["www.ethereal.com"]), [packets[:half], packets[half:]], rounds=2)
        self.assertEqual(status, FAIL)
        self.assertEqual(len(lines), 1)

    def test_an_allowed_device_prints_nothing(self):
        status, lines = self.run_watch(
            claims(["www.ethereal.com", "pagead2.googlesyndication.com"]), [_packets()], rounds=1)
        self.assertEqual((status, lines), (PASS, []))

    def test_an_unclaimed_device_is_mentioned_once(self):
        status, lines = self.run_watch({}, [_packets(), _packets()], rounds=2)
        self.assertEqual(status, UNVERIFIED)
        self.assertEqual(lines, ["12:00:00 [??] 145.254.160.237: no claims for this device yet"])

    def test_a_declared_device_that_never_appears_is_mentioned_once(self):
        declared = {**claims(["www.ethereal.com", "pagead2.googlesyndication.com"]),
                    "10.0.0.99": {"name": "camera", "allowed_domains": [], "allowed_ips": []}}
        status, lines = self.run_watch(declared, [_packets(), _packets()], rounds=2)
        self.assertEqual(status, UNVERIFIED)
        self.assertEqual(lines, ["12:00:00 [??] 10.0.0.99: declared, but not seen yet"])

    def test_ctrl_c_stops_the_watch_through_scapys_own_sniff(self):
        """scapy's sniff() swallows KeyboardInterrupt unless asked not to,
        which would make Ctrl-C end only the current window."""
        from scapy.all import sniff as scapy_sniff
        calls = 0

        def interrupted(iface, prn, store, timeout, **kwargs):
            nonlocal calls
            calls += 1
            seen = 0

            def prn_then_ctrl_c(pkt):
                nonlocal seen
                seen += 1
                if seen == 3:
                    raise KeyboardInterrupt  # what a real Ctrl-C raises inside the capture loop
                prn(pkt)
            scapy_sniff(offline=str(FIXTURE), prn=prn_then_ctrl_c, store=store, **kwargs)

        with self.assertRaises(KeyboardInterrupt):
            watch(claims(["www.ethereal.com"]), iface="test0", window=1, rounds=3, out=lambda line: None,
                  sniff=interrupted, clock=lambda fmt: "12:00:00")
        self.assertEqual(calls, 1)

    def test_an_alert_names_what_is_new_not_what_was_already_sent(self):
        old = [f"{c}.tracker.example" for c in "abc"]
        windows = [captured([query(n) for n in old]), captured([query(n) for n in old + ["z.tracker.example"]])]
        with mock.patch("drift.watch.send") as send:
            watch(claims([]), iface="test0", window=1, rounds=2, notify="HOOK", out=lambda line: None,
                  sniff=replaying(windows), clock=lambda fmt: "12:00:00")
        sent = [call.args[0][0]["unexpected_domains"] for call in send.call_args_list]
        self.assertEqual(sent, [old, ["z.tracker.example"]])

    def test_no_capture_permission_is_a_clear_error(self):
        def denied(**kw):
            raise PermissionError("Operation not permitted")
        with self.assertRaises(CaptureError) as caught:
            watch(claims([]), iface="eth0", window=1, rounds=1, out=lambda s: None, sniff=denied)
        self.assertIn("CAP_NET_RAW", str(caught.exception))


class TestBoundedState(unittest.TestCase):
    """What lets `drift watch` run for months: evidence is checked and then
    dropped, and everything kept across windows has a size limit."""

    def run_watch(self, claims_, windows, limit):
        lines = []
        status = watch(claims_, iface="test0", window=1, rounds=len(windows), out=lines.append,
                       sniff=replaying(windows), clock=lambda fmt: "12:00:00", limit=limit)
        return status, lines

    def test_a_lookup_in_one_window_still_counts_in_the_next(self):
        first = captured([query("api.vendor.example"), lookup("api.vendor.example", "93.184.215.14")])
        second = captured([syn("93.184.215.14")])  # no lookup and no name in this window
        status, lines = self.run_watch(claims(["api.vendor.example"]), [first, second], limit=100)
        self.assertEqual((status, lines), (PASS, []))

    def test_a_full_window_is_checked_early_and_nothing_is_lost(self):
        names = [f"n{i}.tracker.example" for i in range(25)]
        status, lines = self.run_watch(claims([]), [captured([query(n) for n in names])], limit=10)
        self.assertEqual(status, FAIL)
        self.assertGreater(len(lines), 1)  # checked more than once inside the window
        reported = [n for line in lines for n in line.split("contacted ", 1)[1]
                    .removesuffix(", outside its declared allow-list").split(", ")]
        self.assertEqual(sorted(reported), sorted(names))  # each one, exactly once

    def test_what_was_reported_is_bounded_too(self):
        """Past `limit` violations the oldest is forgotten, so one that comes
        back after that is reported again rather than remembered forever."""
        names = [f"{c}.tracker.example" for c in "abcde"]
        status, lines = self.run_watch(
            claims([]), [captured([query(n) for n in names]), captured([query("a.tracker.example"),
                                                                     query("e.tracker.example")])], limit=3)
        again = lines[-1].split("contacted ", 1)[1]
        self.assertEqual((status, again), (FAIL, "a.tracker.example, outside its declared allow-list"))

    def test_recent_forgets_the_oldest_first(self):
        recent = Recent(3)
        recent.update(["a", "b", "c"])
        recent.add("a")    # used again: now the newest
        recent.add("d")    # past the limit: "b" is the oldest
        self.assertEqual(([x in recent for x in "abcd"], len(recent)), ([True, False, True, True], 3))

    def test_forget_drops_evidence_but_keeps_lookups(self):
        extractor = Extractor(limit=3)
        for pkt in captured([lookup("api.vendor.example", "93.184.215.14"), query("a.example"),
                             query("b.example")]):
            extractor.feed(pkt)
        self.assertTrue(extractor.full())  # the device's MAC and two names
        extractor.forget()
        self.assertEqual((extractor.report(), extractor.size, extractor.full()), ({}, 0, False))
        for pkt in captured([syn("93.184.215.14")]):
            extractor.feed(pkt)
        self.assertEqual(extractor.report()[DEVICE]["direct_ips"], [])

    def test_unfinished_flows_are_dropped_oldest_first_not_all_at_once(self):
        from scapy.all import TCP, Raw
        extractor = Extractor()
        partial = captured([syn("93.184.215.14") / Raw(b"\x16\x03\x01\x02\x00" + b"\x01" * 40)])[0]
        for port in range(1, _MAX_PENDING_FLOWS + 2):   # one more than the cap
            partial[TCP].sport = port
            extractor.feed(partial)
        flows = [flow[1] for flow in extractor.hellos]
        self.assertEqual((len(flows), flows[0], flows[-1]), (_MAX_PENDING_FLOWS, 2, _MAX_PENDING_FLOWS + 1))


class TestWatchExitCode(unittest.TestCase):
    """`drift watch --rounds N` ends with the same contract as `drift check`."""

    def exit_code(self, outcome, *flags):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "claims.yaml"
            path.write_text(f"devices:\n  - id: '{DEVICE}'\n", encoding="utf-8")
            with mock.patch("drift.watch.watch", side_effect=[outcome]), \
                    contextlib.redirect_stderr(io.StringIO()):
                try:
                    return main(["watch", str(path), "--rounds", "1", *flags])
                except SystemExit as exc:
                    return exc.code

    def test_statuses_map_to_the_check_exit_codes(self):
        self.assertEqual([self.exit_code(s) for s in (PASS, FAIL, UNVERIFIED)], [0, 1, 2])
        self.assertEqual(self.exit_code(UNVERIFIED, "--allow-unverified"), 0)

    def test_no_capture_permission_exits_2_and_ctrl_c_makes_no_claim(self):
        self.assertEqual(self.exit_code(CaptureError("no permission")), 2)
        self.assertEqual(self.exit_code(KeyboardInterrupt()), 130)


if __name__ == "__main__":
    unittest.main()
