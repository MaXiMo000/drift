"""Run: python tests/test_soak.py

A long `drift watch` fed traffic that never repeats: every packet brings a
new name, lookup, address or device, or a flow that never finishes -- the
worst case for anything that grows. The packets are real scapy packets,
re-addressed in place so that tens of thousands stay quick to make.

Python's traced memory is sampled at every window boundary. It has to
level off and stay level: once every bounded store is full, its trend
(a least-squares slope, which looks past the wobble of dict tables
resizing) must stay under 5% of what the same traffic, kept without any
bound, adds per window.
"""
from __future__ import annotations

import pathlib
import sys
import tracemalloc
import unittest

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw  # loaded before memory is traced

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from drift.check import FAIL
from drift.pcap import Extractor
from drift.watch import watch

WINDOWS, PER_WINDOW, LIMIT = 24, 1000, 500
SETTLED = WINDOWS // 3  # by now every bounded store, unfinished flows included, is full
CONTROL_WINDOWS = 4
DECLARED = "10.0.0.1"  # allowed nothing, so every name it uses is a new violation
ROUTER, MAC = "11:22:33:44:55:66", "00:11:22:33:44:55"


def traffic(window: int):
    """PER_WINDOW packets, none like any packet before it. The same few
    packet objects are yielded again and again, changed in place."""
    out, back = Ether(src=MAC, dst=ROUTER), Ether(src=ROUTER, dst=MAC)
    query = out / IP(dst="10.0.0.254") / UDP(sport=5353, dport=53) / DNS(qr=0, qd=DNSQR(qname="x"))
    answer = back / IP(src="10.0.0.254") / UDP(sport=53, dport=5353) / DNS(
        qr=1, qd=DNSQR(qname="x"), ancount=1, an=DNSRR(rrname="x", type="A", rdata="93.0.0.1"))
    syn = out / IP() / TCP(dport=8883, flags="S")
    request = out / IP() / TCP(dport=80, flags="PA") / Raw()
    partial_hello = out / IP() / TCP(dport=443, flags="PA") / Raw(b"\x16\x03\x01\x02\x00" + b"\x01" * 40)
    partial_head = out / IP() / TCP(dport=80, flags="PA") / Raw(b"GET / HTTP/1.1\r\nHost: unfinish")

    for n in range(window * PER_WINDOW, (window + 1) * PER_WINDOW):
        device = DECLARED if n % 30 < 6 else f"10.{n // 65536 % 256}.{n // 256 % 256}.{n % 256}"
        octets = f"{n // 65536 % 256}.{n // 256 % 256}.{n % 256}"
        name = f"n{n}.soak.example"
        kind = n % 6
        if kind == 0:
            pkt = query
            pkt[DNS].qd[0].qname = name
        elif kind == 1:
            pkt = answer
            pkt[IP].dst = device
            pkt[DNS].an[0].rdata = "93." + octets
        elif kind == 2:
            pkt = syn
            pkt[IP].dst = "45." + octets
        elif kind == 3:
            pkt = request
            pkt[IP].dst = "52." + octets
            pkt[Raw].load = b"GET / HTTP/1.1\r\nHost: " + name.encode() + b"\r\n\r\n"
        else:
            pkt = partial_hello if kind == 4 else partial_head
            pkt[IP].dst = ("54." if kind == 4 else "34.") + octets
        if kind != 1:
            pkt[IP].src = device
        if TCP in pkt:
            pkt[TCP].sport = 1024 + n % 60000
        yield pkt


class TestSoak(unittest.TestCase):
    def test_watch_memory_levels_off_and_stays_level(self):
        samples, windows, printed = [], iter(range(WINDOWS)), 0

        def sniff(iface, prn, store, timeout, chainCC):
            samples.append(tracemalloc.get_traced_memory()[0])
            for pkt in traffic(next(windows)):
                prn(pkt)

        def out(line):
            nonlocal printed
            printed += 1

        claims = {DECLARED: {"name": "soak device", "allowed_domains": [], "allowed_ips": []}}
        tracemalloc.start()
        try:
            status = watch(claims, iface="soak0", window=1, rounds=WINDOWS, out=out, sniff=sniff,
                           clock=lambda fmt: "", limit=LIMIT)
            samples.append(tracemalloc.get_traced_memory()[0])
        finally:
            tracemalloc.stop()

        control = self.unbounded_growth_per_window()
        trend = slope(samples[SETTLED:-1])  # the last sample is after watch() returned
        print(f"\nsoak: {WINDOWS * PER_WINDOW} packets in {WINDOWS} windows, {printed} lines printed. "
              f"Traced KB per window: {[round(x / 1e3) for x in samples[:-1]]}. "
              f"Trend once settled: {trend / 1e3:+.1f} KB/window; the same traffic unbounded: "
              f"{control / 1e3:+.0f} KB/window.", file=sys.stderr)
        self.assertEqual(status, FAIL)
        self.assertGreater(printed, WINDOWS * PER_WINDOW // 30)  # it kept reporting to the end
        self.assertGreater(control, 0)
        self.assertLess(trend, control / 20)

    def unbounded_growth_per_window(self) -> float:
        """The same traffic in an Extractor that keeps everything, as for a capture file."""
        tracemalloc.start()
        try:
            extractor, samples = Extractor(), []
            for window in range(CONTROL_WINDOWS):
                samples.append(tracemalloc.get_traced_memory()[0])
                for pkt in traffic(window):
                    extractor.feed(pkt)
            samples.append(tracemalloc.get_traced_memory()[0])
        finally:
            tracemalloc.stop()
        return (samples[-1] - samples[1]) / (CONTROL_WINDOWS - 1)


def slope(ys: list[int]) -> float:
    """Least-squares growth per step."""
    mean_x, mean_y = (len(ys) - 1) / 2, sum(ys) / len(ys)
    return (sum((x - mean_x) * (y - mean_y) for x, y in enumerate(ys))
            / sum((x - mean_x) ** 2 for x in range(len(ys))))


if __name__ == "__main__":
    unittest.main()
