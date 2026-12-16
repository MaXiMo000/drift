# drift

[![ci](https://github.com/MaXiMo000/drift/actions/workflows/ci.yml/badge.svg)](https://github.com/MaXiMo000/drift/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/drift-evidence)](https://pypi.org/project/drift-evidence/)

**Does each device on your network contact only what it's allowed to?**
drift reads what every device actually contacted, from a packet capture,
Zeek logs or live traffic, and checks it against a declared allow-list or
the maker's own RFC 8520 MUD file.

<p align="center"><img src="https://raw.githubusercontent.com/MaXiMo000/drift/main/docs/demo.svg" alt="drift reporting that a device contacted a domain outside its allow-list" width="100%"></p>

```
pip install drift-evidence
drift check capture.pcap claims.yaml
```

Each device gets one of three results: `pass`, `fail` (with every
undeclared destination named) or `unverified`. Unverified is never a
pass: a device with no claims, a declared device that never appears, or
an empty capture exits `2`, not `0`.

**Limits.** drift reads DNS lookups, TLS server names, HTTP `Host:`
headers and connections to addresses a device never looked up, without
decrypting anything. It can't see names inside QUIC, Encrypted Client
Hello or DNS-over-HTTPS (those show up as direct-IP contacts or a
provider's public name), or traffic it isn't given. More under
[What this does NOT do](#what-this-does-not-do).

## Install

```
pip install drift-evidence   # the command it installs is `drift`
```

(`drift` was already taken on PyPI, so the package is `drift-evidence`; the command
is still `drift`.)

## Use

Declare what each device is allowed to contact, in `claims.yaml`:

```yaml
devices:
  - id: "192.168.1.42"             # an IP -- or a MAC, "aa:bb:cc:dd:ee:ff",
    name: "smart bulb"             #   which survives a DHCP lease change
    allowed_domains:
      - vendor.example.com         # exactly this domain
      - "*.cdn.example.net"        # any subdomain of cdn.example.net, at any depth
    allowed_ips:                   # direct-IP contacts that are fine (optional)
      - "203.0.113.0/24"
    mud: bulb.mud.json             # the maker's RFC 8520 MUD file (optional)
```

A plain entry matches only itself: `vendor.example.com` does not cover
`telemetry.vendor.example.com`. A leading `*.` covers every subdomain but
not the domain itself, so list both if both are allowed. No other wildcard
form is accepted, so an allow-list never quietly covers more than it names.

**MUD files.** [RFC 8520](https://www.rfc-editor.org/rfc/rfc8520)
Manufacturer Usage Descriptions are the IETF standard for a manufacturer
to publish exactly what its device needs to talk to. Point `mud:` at one
(a path relative to `claims.yaml`) and every DNS name in its access lists
joins the allow-list -- so the check becomes "does this device do only
what its maker says it does," in the maker's own words.

Then check a real capture against it:

```
drift check capture.pcap claims.yaml
```

Every device gets one of three results: `pass` (it has claims and stayed
within them), `fail` (it contacted something outside them, named in the
report) or `unverified` (drift could not check it). A device in the
traffic with no entry in `claims.yaml` is unverified, and so is a declared
device that never appears in the traffic -- a mistyped MAC, or a capture
taken on the wrong interface. Unverified is never a silent pass.
`--json` prints the full report in a stable shape (see
[Scripting](#scripting-exit-codes-and-json)).

| Exit code | Meaning |
|---|---|
| `0` | every device passed |
| `1` | a device contacted something it is not allowed to (this wins over unverified) |
| `2` | nothing failed, but something is unverified, or something went wrong (an unreadable capture, a bad claims file, a crash, a webhook that refused the alert); the reason is on stderr |

`--allow-unverified` turns an unverified run into exit `0`; the report
still says unverified, and a run that could not happen still exits `2`.

**Don't have a claims file yet?** `drift learn` writes one from what a
capture shows:

```
drift learn capture.pcap --device 192.168.1.42 --by-mac > claims.yaml
```

It's a baseline to review, not something to trust blindly: anything the
device was already doing wrong during that capture is now in its
allow-list. Capture a fresh setup, learn once, then check every later
capture against it -- that's what catches a firmware update that starts
talking to somewhere new.

**Already run Zeek?** Point `check` or `learn` at the log directory
instead of a capture:

```
drift check /opt/zeek/logs/current claims.yaml
```

drift reads `dns.log` (queries, and the addresses their answers handed
out), `ssl.log` (the server name), `http.log` (the Host header) and
`conn.log` (every flow, for direct-IP contacts) -- the same four signals
it reads from packets. Both of Zeek's formats work, tab-separated and
JSON, gzipped or not, rotated files included. Checked against real Zeek
6.2 logs of the WRCCDC 2018 competition traffic (Brim's public sample
set): 171 devices, about 3,000 DNS names and 1,700 TLS server names, and
the tab-separated and JSON logs of that traffic give identical results.

**Alerts.** `--notify VAR` posts a summary to the Slack or Discord
webhook URL held in the environment variable `VAR` whenever the run exits
non-zero: a device failed, or something is unverified, so a capture that
silently stopped still reaches you. `--notify-on always` posts after every
run; with `--allow-unverified`, an unverified run exits `0` and posts
nothing.
The summary names each failed declared device and up to three of its
unexpected destinations, and only counts the rest; it never carries the
full report (see Privacy). The URL is read from the environment, never
the command line, because it is a credential, and must be `https://` (or
plain `http://` to the same machine). Run it from cron or a systemd timer
after each capture rotation and a new destination reaches you as a
message.

## Watch live

On a machine that sees the traffic (a Raspberry Pi on a mirror port, a
Linux router, the host itself):

```
$ sudo drift watch claims.yaml --iface eth0
drift: watching eth0, checking every 300s against 1 declared device(s)
08:28:06 [XX] 127.0.0.1: contacted telemetry.example, tracker.example, outside its declared allow-list
```

(Real output, from the CI check: a device allowed only `allowed.example`
looked up `tracker.example` and sent an HTTP request naming
`telemetry.example`.) The live path reads packets with the same code as a
capture file, and CI runs it as root on real loopback traffic.

Every `--window` seconds (default 300) it checks that window's traffic and
prints only what's new: each violation once, each device with no claims
once, and each declared device not seen yet once. `--notify ENV_VAR` posts
each new violation to a webhook, as `check` does. `--rounds N` stops after
N windows and exits with the same codes as `check` (`--allow-unverified`
included); stopped with Ctrl-C, it exits 130 and claims nothing.

Memory stays flat however long it runs. Each window's evidence is dropped
once it has been checked, and a window busy enough to gather 50,000
pieces of it is checked early instead of growing. What each device looked
up and named is kept across windows, the most recent 50,000 of each, so an
address a device looked up an hour ago still isn't a "direct IP" contact
now.

Capturing needs root or `CAP_NET_RAW` on Linux and Npcap on Windows;
without them it says so and exits rather than watching nothing.

## Scripting: exit codes and JSON

`drift check --json` is made to be wrapped, by
[invariant](https://github.com/MaXiMo000/invariant) or any script: the
exit code is the verdict and stdout is the evidence.

```python
proc = subprocess.run(["drift", "check", capture, claims, "--json"], capture_output=True, text=True)
status = {0: "pass", 1: "fail"}.get(proc.returncode, "unverified")  # 2: unverified, or could not run
report = json.loads(proc.stdout) if proc.stdout else None            # None: could not run, see stderr
```

The report for the capture at the top of this page:

```json
{
  "schema_version": 1,
  "status": "fail",
  "results": [
    {
      "device_id": "145.254.160.237",
      "mac": "00:00:01:00:00:00",
      "seen": true,
      "observed_domains": ["pagead2.googlesyndication.com", "www.ethereal.com"],
      "direct_ips": [],
      "status": "fail",
      "detail": "'test workstation' contacted domain(s) outside its declared allow-list: pagead2.googlesyndication.com",
      "unexpected_domains": ["pagead2.googlesyndication.com"],
      "unexpected_ips": []
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `schema_version` | `1`. Fields are only ever added under one version; removing one or changing what it means is a new version. |
| `status` | the whole run: `fail` if any device failed, else `unverified` if any device is unverified or nothing was checked, else `pass`. `--allow-unverified` changes the exit code, never this. |
| `results` | one entry per device seen in the traffic, then one per declared device never seen, each group sorted by `device_id` |

Each entry in `results`:

| Field | Meaning |
|---|---|
| `device_id` | the source IP, or for a declared device never seen, its id in the claims file (an IP or a MAC) |
| `mac` | the MAC address seen sending from that IP, or `null` |
| `seen` | `false` only for a declared device that never appeared |
| `status` | `pass`, `fail` or `unverified` |
| `detail` | one sentence for people; parse the other fields instead |
| `observed_domains` | every name the device looked up or used (DNS, SNI, `Host:`), sorted |
| `direct_ips` | public addresses it contacted without looking up or naming them, sorted |
| `unexpected_domains`, `unexpected_ips` | the ones outside its claims; non-empty only on `fail` |

When drift could not check anything (an unreadable capture, a bad claims
file, a crash), stdout is empty, the reason is on stderr and the exit code
is `2`. A webhook that refuses the alert fails after the report is
printed: the report stands, the reason is on stderr, and the exit code is
`2`, or `1` if a device failed. `tests/test_cli.py` pins every field
above.

## How domains are actually extracted

Four signals, none of which needs anything decrypted:

- **DNS query names** -- the device asking "where is X", visible even when
  the connection to X itself is encrypted.
- **TLS SNI** -- the server name a TLS ClientHello sends in the clear
  before encryption starts. This names almost every HTTPS connection a
  modern device makes, including ones to a host it resolved some other way
  (DNS-over-HTTPS, an answer cached from before the capture started).
  ClientHellos split across TCP segments -- common now that post-quantum
  key shares make them bigger than one packet -- are reassembled first.
- **HTTP `Host:` headers** -- cleartext HTTP only.
- **Direct IP contacts** -- connections to a public address the device
  never looked up (no DNS answer to that device in the capture: to that
  address, or to its MAC over the other address family, so a dual-stack
  device's IPv6 lookups cover its IPv4 connections; another device's
  lookup never counts) and never named
  (no SNI, no `Host:`). A device that talks to hardcoded IPs is exactly the
  one a DNS-only check misses. Each one fails the device unless it's in
  `allowed_ips`. Local-network traffic is never counted.

Devices are the addresses that *initiated* something; a server that only
answered never shows up as a device.

## What this does NOT do

- **Doesn't decrypt QUIC.** HTTP/3's ClientHello is encrypted with keys
  derived from the connection ID -- recoverable, but real work of its own.
  A QUIC connection to an address the device never resolved over plain DNS
  therefore shows up as a direct-IP contact, not by name.
- **Doesn't see names inside DNS-over-HTTPS** -- only the TLS SNI of the
  DoH server itself.
- **Doesn't see through Encrypted Client Hello (ECH).** With ECH the real
  server name is encrypted, and the SNI in the clear is the provider's
  public name (a CDN's, say), so the device is checked against that name,
  not the site it reached. A plain DNS lookup, where the device made one,
  still names the real site.
- **No way to see traffic it isn't given.** `drift watch` reads the
  interface it runs on; getting a device's traffic there (a mirror port,
  running on the router, a Pi as the access point) is the network's job.
- **No MAC addresses from Zeek** unless its conn.log records
  `orig_l2_addr`, which Zeek's default configuration does not. Without
  it, Zeek-read devices are keyed by IP only, and a lookup a dual-stack
  device made over IPv6 doesn't cover its IPv4 connections (in a capture,
  its MAC ties the two together).
- **IP identity across a capture.** A claims file can name a device by
  MAC, and drift records the MAC seen for each source IP. But within one
  capture, if two devices held the same IP at different times, they're
  still counted as one. A device whose address and MAC match two
  different entries is `unverified` rather than guessed.
- **One MAC, several devices.** A claim keyed by MAC covers every address
  that sends from that MAC. Behind a router or an extender that rewrites
  MACs, that is several devices, all checked (and alerted on) as the one
  you declared: key those by IP.

## Privacy

drift makes no network calls unless you pass `--notify`. It reads the
capture or the Zeek logs from disk (or the interface, for `watch`), and
the report goes to stdout; nothing is uploaded or phoned home.

With `--notify`, one summary goes to the webhook you named: the overall
result, the ids of the declared devices that failed with up to three
unexpected destinations each, and how many devices could not be checked.
Never the full report, and never a single domain of a device that has
no claims: a bystander's traffic stays on the machine.

The thing to actually be careful of is upstream of drift, not in it: a
`.pcap` captured on a shared network (a router's mirror port, a home
Wi-Fi capture) records *every* device's traffic that happened to be on
the wire, not just the one you're checking. `extract_domains` (in
`pcap.py`) buckets by every source IP it sees, and `check_pcap` reports
on every one of them -- a device with no entry in `claims.yaml` still
comes back `unverified`, **with its full list of observed domains
included in the report**, exactly the same as a declared device's would
be. Point drift at a capture that includes a housemate's phone or a
guest's laptop, and their browsing domains end up in your output, not
just your smart bulb's.

That's not a bug to fix -- filtering out "devices you didn't mean to
capture" isn't something drift can know how to do, since it has no way
to tell an incidental bystander's IP from a device you meant to declare
later. It's a fact about what a shared-network capture *is*, and worth
knowing before you paste a report somewhere or hand it to someone else:
capture only what you mean to, and treat the report as covering
everyone who was on the network at the time, not just the device named
in your claims file.

## Scope

This is for checking traffic *you* captured on a network *you* own,
against claims *you* declared. It has no notion of any real device
manufacturer's actual claims and ships with no data about any real
product.

## Tested against real traffic, not synthetic fixtures

The demo at the top is real output. `tests/fixtures/http.cap` is a real
capture downloaded from
[Wireshark's own official sample-captures page](https://wiki.wireshark.org/SampleCaptures)
(see `tests/fixtures/PROVENANCE.md`) — 2004-era traffic of a client
requesting a page from `www.ethereal.com` (Wireshark's former name)
whose response pulled in a Google AdSense ad from
`pagead2.googlesyndication.com`. That's a real DNS query *and* a real
HTTP request to an undeclared third party, sitting in a 20-year-old
capture nobody built for this purpose — exactly the shape `drift` exists
to catch, found in genuine traffic rather than constructed to prove a
point.

Also run against captures from Chris Sanders' *Practical Packet Analysis*
([chrissanders/packets](https://github.com/chrissanders/packets)):

- `cryptowall4_c2.pcapng`, a real CryptoWall 4 infection. Declare the
  host may reach `*.microsoft.com` and `*.windowsupdate.com`, and
  `drift check` fails it on `homealldaylong.com` -- the ransomware's
  command-and-control domain.
- `lotsofweb.pcapng` (10 MB of browsing) taught `drift learn` three kinds
  of junk, all fixed in 0.3.0: `googleads.g.doublecl`, a Host header cut
  off where the request split across TCP segments (request heads are now
  reassembled, and only a complete line counts); `128.16.16.172.in-addr.arpa`,
  a reverse lookup of the device's own address; and
  `digg.com.localdomain`-style search-domain retries and `.local` mDNS
  names. None of those is a destination.

## Tests

```
pip install -e .
python tests/test_pcap.py      # extraction, against the real fixture above
python tests/test_signals.py   # SNI, direct IPs, MAC ids, allowed_ips, MUD, learn
python tests/test_claims.py    # claims.yaml validation
python tests/test_check.py     # pass/fail/unverified classification
python tests/test_cli.py       # the real CLI entry point, against the real fixture
python tests/test_zeek.py      # Zeek logs, both formats
python tests/test_notify.py    # webhook alerts: summary only, URL checks
python tests/test_watch.py     # drift watch, replayed through a stand-in for sniff()
python tests/test_soak.py      # drift watch's memory over 24,000 packets that never repeat
```

`test_signals.py` uses a real ClientHello produced by the local OpenSSL
(through Python's `ssl` module), split across two TCP segments inside a
capture generated with scapy -- a real device's traffic can't be
committed to a public repo, but the bytes being parsed are real.

## Project layout

```
drift/
  cli.py       the drift command: check, learn, watch; exit codes and --json
  pcap.py      packets (a capture file or a live interface) -> what each device contacted
  zeek.py      the same from Zeek's dns, ssl, http and conn logs
  claims.py    claims.yaml and RFC 8520 MUD files
  check.py     pass, fail or unverified for each device
  watch.py     drift watch: the check on a live interface, window by window
  notify.py    the webhook summary
tests/         a unittest file per area (see Tests); test_soak.py is watch's memory soak
  fixtures/    http.cap, from Wireshark's sample captures (see PROVENANCE.md)
docs/demo.svg  the demo at the top of this page
```

## Related

- [witness](https://github.com/MaXiMo000/witness) checks a website's own
  traffic against its declared privacy claims, from inside a browser;
  drift does the same for any device on a network you own.
- [invariant](https://github.com/MaXiMo000/invariant) runs checks like
  this one as a suite under the same pass / fail / unverified rule; see
  [Scripting](#scripting-exit-codes-and-json).

MIT licensed.
