"""drift check <capture> <claims.yaml> [--json] [--allow-unverified] [--notify ENV_VAR]
drift learn <capture> [--device IP]... [--by-mac]
drift watch <claims.yaml> [--iface NAME] [--window SECONDS] [--rounds N] [--allow-unverified] [--notify ENV_VAR]

<capture> is a .pcap/.pcapng file, or a directory of Zeek logs.

Exit codes: 0 every device passed, 1 a device contacted something it is not
allowed to, 2 nothing failed but something is unverified (a device with no
claims, a declared device that never appeared) or drift could not run."""
from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from typing import NoReturn

import yaml

from .check import FAIL, PASS, SCHEMA_VERSION, UNVERIFIED, check_pcap, overall
from .claims import ClaimsError, load_claims
from .notify import NotifyError, send
from .pcap import extract_domains
from .zeek import ZeekError, extract_zeek

_TAG = {PASS: "OK", FAIL: "XX", UNVERIFIED: "??"}
_EXIT = {PASS: 0, FAIL: 1, UNVERIFIED: 2}


def _die(message: str) -> NoReturn:
    """Exit 2: drift could not check anything, which is neither a pass nor a fail."""
    print(f"drift: {message}", file=sys.stderr)
    raise SystemExit(2)


def _exit_code(status: str, allow_unverified: bool) -> int:
    return 0 if status == UNVERIFIED and allow_unverified else _EXIT[status]


def _extract(pcap: str) -> dict:
    if os.path.isdir(pcap):
        try:
            return extract_zeek(pcap)
        except (ZeekError, OSError, ValueError) as exc:
            _die(f"could not read the Zeek logs in {pcap}: {exc}")
    try:
        return extract_domains(pcap)
    except OSError as exc:
        _die(f"could not read {pcap}: {exc}")
    except Exception as exc:  # noqa: BLE001 -- scapy's own parse errors vary by malformation
        _die(f"could not parse {pcap} as a packet capture ({exc})")


def _check(args) -> int:
    try:
        claims = load_claims(args.claims)
    except ClaimsError as exc:
        _die(str(exc))
    results = check_pcap(_extract(args.pcap), claims)
    status = overall(results)

    if args.json:
        print(json.dumps({"schema_version": SCHEMA_VERSION, "status": status, "results": results}, indent=2))
    else:
        for r in results:
            print(f"[{_TAG[r['status']]}] {r['device_id']}: {r['detail']}")
        n_fail = sum(1 for r in results if r["status"] == FAIL)
        n_unverified = sum(1 for r in results if r["status"] == UNVERIFIED)
        summary = f"{len(results) - n_fail - n_unverified}/{len(results)} pass"
        if n_fail:
            summary += f", {n_fail} fail"
        if n_unverified:
            summary += f", {n_unverified} unverified"
        print(f"\n{summary}")

    code = _exit_code(status, args.allow_unverified)
    if args.notify and (code or args.notify_on == "always"):
        try:
            send(results, args.notify)
            print(f"notified ${args.notify}", file=sys.stderr)
        except NotifyError as exc:
            print(f"drift: {exc}", file=sys.stderr)
            return 1 if code == 1 else 2  # an alert that failed never hides a failed device
    return code


def _learn(args) -> int:
    """A starting claims file from what a capture actually shows: a
    baseline to review, not something to trust blindly -- a device that
    was already misbehaving during the capture gets that baked in."""
    observed = _extract(args.pcap)
    devices = []
    for ip, obs in sorted(observed.items()):
        if args.device and ip not in args.device:
            continue
        domains = sorted({d for key in ("dns", "http", "sni") for d in obs[key]})
        entry = {"id": obs["mac"] if args.by_mac and obs["mac"] else ip, "name": ip,
                 "allowed_domains": domains}
        if obs["direct_ips"]:
            entry["allowed_ips"] = obs["direct_ips"]
        devices.append(entry)
    if not devices:
        _die("no devices in that capture" + (" match --device" if args.device else ""))
    print(f"# Learned from {args.pcap}. Review before trusting: anything the device\n"
          f"# was already doing wrong during this capture is now in the allow-list.")
    print(yaml.safe_dump({"devices": devices}, sort_keys=False), end="")
    return 0


def _watch(args) -> int:
    from .watch import CaptureError, watch
    try:
        claims = load_claims(args.claims)
    except ClaimsError as exc:
        _die(str(exc))
    print(f"drift: watching {args.iface or 'the default interface'}, checking every {args.window:g}s "
          f"against {len(claims)} declared device(s)", file=sys.stderr, flush=True)
    try:
        status = watch(claims, iface=args.iface, window=args.window, rounds=args.rounds,
                       notify=args.notify, out=lambda line: print(line, flush=True))
    except CaptureError as exc:
        _die(str(exc))
    except KeyboardInterrupt:
        return 130  # stopped by hand: no verdict either way
    return _exit_code(status, args.allow_unverified)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="drift")
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser(
        "check", help="check devices in a packet capture against their declared destinations")
    check_p.add_argument("pcap", metavar="capture",
                         help="a packet capture (.pcap/.pcapng) or a directory of Zeek logs")
    check_p.add_argument("claims", help="drift-claims.yaml")
    check_p.add_argument("--json", action="store_true",
                         help="print the full report as JSON (schema_version 1, see the README)")
    check_p.add_argument("--allow-unverified", action="store_true",
                         help="exit 0 when nothing failed, even if some devices could not be verified")
    check_p.add_argument("--notify", metavar="ENV_VAR",
                         help="POST a summary to the Slack/Discord webhook URL held in this variable")
    check_p.add_argument("--notify-on", choices=("fail", "always"), default="fail",
                         help="fail: whenever the run does not pass, i.e. exits non-zero (default); "
                              "always: every run")
    check_p.set_defaults(func=_check)

    learn_p = sub.add_parser(
        "learn", help="print a starting claims file from what a capture shows each device doing")
    learn_p.add_argument("pcap", metavar="capture",
                         help="a packet capture (.pcap/.pcapng) or a directory of Zeek logs")
    learn_p.add_argument("--device", action="append", metavar="IP",
                         help="only this device (repeatable)")
    learn_p.add_argument("--by-mac", action="store_true",
                         help="key devices by MAC address instead of IP, where the capture has one")
    learn_p.set_defaults(func=_learn)

    watch_p = sub.add_parser(
        "watch", help="check devices live on a network interface, reporting each new violation")
    watch_p.add_argument("claims", help="drift-claims.yaml")
    watch_p.add_argument("--iface", help="interface to capture on (default: the system's default)")
    watch_p.add_argument("--window", type=float, default=300,
                         help="seconds to capture before each check (default: 300)")
    watch_p.add_argument("--rounds", type=int,
                         help="stop after this many windows (default: run until stopped)")
    watch_p.add_argument("--allow-unverified", action="store_true",
                         help="with --rounds, exit 0 when nothing failed, even if some devices could not be verified")
    watch_p.add_argument("--notify", metavar="ENV_VAR",
                         help="POST each new violation to the Slack/Discord webhook URL held in this variable")
    watch_p.set_defaults(func=_watch)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception:  # noqa: BLE001 -- a crash is no verdict: exit 2, so 1 only ever means a device failed
        traceback.print_exc()
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
