"""`drift watch`: the same check as `drift check`, on a live interface.

Packets are read for a window, then that window's evidence is checked
against the claims, only what is new is printed (and sent to the webhook),
and the evidence is dropped, so memory stays flat however long it runs.
A window that gathers more than `LIMIT` pieces of evidence is checked
early rather than dropping any. What each device looked up and named is
kept across windows (the most recent `LIMIT` of each): an address a
device resolved an hour ago is still not a "direct IP" contact now.

Capturing needs root or CAP_NET_RAW on Linux, and Npcap on Windows.
"""
from __future__ import annotations

import time

from .check import FAIL, PASS, UNVERIFIED, check_pcap
from .notify import NotifyError, send
from .pcap import Extractor, Recent

LIMIT = 50_000


class CaptureError(RuntimeError):
    pass


def watch(claims: dict, *, iface: str | None, window: float, rounds: int | None = None,
          notify: str | None = None, out=print, sniff=None, clock=time.strftime, limit: int = LIMIT) -> str:
    """Returns the run's status: fail if a device contacted something it is
    not allowed to, else unverified if a device had no claims or a declared
    device never appeared, else pass. `sniff`, `clock` and `limit` are
    swappable so the loop can be tested without a network interface."""
    if sniff is None:
        from scapy.all import sniff
    extractor = Extractor(limit)
    reported = Recent(limit)   # (device, destination) violations already printed
    announced = Recent(limit)  # devices already printed as unverified
    never_seen = set(claims)   # declared devices no check has seen yet
    failed = unclaimed = False

    def check() -> None:
        nonlocal failed, unclaimed
        results = check_pcap(extractor.report(), claims)
        extractor.forget()
        never_seen.intersection_update(r["device_id"] for r in results if not r["seen"])
        fresh = []
        for r in results:
            device = r["device_id"]
            if r["status"] == FAIL:
                failed = True
                new_domains = [d for d in r["unexpected_domains"] if (device, d) not in reported]
                new_ips = [d for d in r["unexpected_ips"] if (device, d) not in reported]
                new = new_domains + new_ips
                if new:
                    reported.update((device, d) for d in new)
                    # The alert names only what is new, as the printed line does.
                    fresh.append({**r, "unexpected_domains": new_domains, "unexpected_ips": new_ips})
                    out(f"{clock('%H:%M:%S')} [XX] {device}: contacted {', '.join(new)}, "
                        "outside its declared allow-list")
            elif r["status"] == UNVERIFIED:
                unclaimed |= r["seen"]
                # A declared device absent from this window but seen before has nothing to report.
                if device not in announced and (r["seen"] or device in never_seen):
                    announced.add(device)
                    why = "no claims for this device yet" if r["seen"] else "declared, but not seen yet"
                    out(f"{clock('%H:%M:%S')} [??] {device}: {why}")
        if fresh and notify:
            try:
                send(fresh, notify)
            except NotifyError as exc:
                out(f"drift: {exc}")

    def on_packet(pkt) -> None:
        extractor.feed(pkt)
        if extractor.full():
            check()

    done = 0
    while rounds is None or done < rounds:
        try:
            # chainCC: scapy's sniff() otherwise swallows Ctrl-C and only the window ends.
            sniff(iface=iface, prn=on_packet, store=False, timeout=window, chainCC=True)
        except (PermissionError, OSError) as exc:
            raise CaptureError(
                f"could not capture on {iface or 'the default interface'}: {exc} -- live capture "
                "needs root or CAP_NET_RAW on Linux, and Npcap on Windows") from exc
        done += 1
        check()
    if failed:
        return FAIL
    return UNVERIFIED if unclaimed or never_seen else PASS
