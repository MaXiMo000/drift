"""Extract what each device actually contacted in a packet capture.

Devices are keyed by source IP, with the MAC address recorded alongside
so a claims file can name a device by MAC and survive a DHCP lease change.

Four signals, all readable without decrypting anything:

- DNS query names -- the device asking "where is X", visible even when the
  connection to X is fully encrypted.
- TLS SNI -- the server name in a TLS ClientHello, sent in the clear before
  encryption starts. This is what names almost every HTTPS connection a
  modern device makes, including ones to a hostname it resolved some other
  way (DNS-over-HTTPS, a cached answer from before the capture started).
- HTTP `Host:` headers -- cleartext HTTP only.
- Direct IP contacts -- connections to a public address the device never
  looked up (no DNS answer to that device in the capture; another device's
  lookup does not count) and never named (no SNI, no Host header). A device
  that talks to hardcoded IPs is exactly the one a DNS-only check misses.

Not read: QUIC (its ClientHello is encrypted with keys derived from the
connection ID -- decryptable, but real work of its own), names inside
DNS-over-HTTPS, and the inner server name of an Encrypted Client Hello
(ECH), where the SNI in the clear is the provider's public name. A QUIC
connection still shows up as a direct IP contact unless the device
resolved that address via plain DNS first.
"""
from __future__ import annotations

import ipaddress
from collections import OrderedDict
from collections.abc import Container


def _parse_host_header(data: bytes) -> str | None:
    """Only a complete line counts. A request split across TCP segments
    ends mid-line, and lotsofweb.pcapng taught "googleads.g.doublecl" as an
    allowed domain that way. The last piece after the split is unfinished
    unless the data ends with CRLF."""
    for line in data.split(b"\r\n")[:-1]:
        if line.lower().startswith(b"host:"):
            return line.split(b":", 1)[1].strip().decode("ascii", errors="replace")
    return None


def parse_client_hello_sni(record: bytes) -> str | None:
    """The server_name from one TLS ClientHello record, or None. `record`
    starts at the TLS record header (0x16 0x03 ..)."""
    try:
        if len(record) < 9 or record[0] != 0x16 or record[5] != 0x01:
            return None
        pos = 9 + 2 + 32                      # record(5)+handshake header(4), version, random
        pos += 1 + record[pos]                # session id
        pos += 2 + int.from_bytes(record[pos:pos + 2], "big")   # cipher suites
        pos += 1 + record[pos]                # compression methods
        end = pos + 2 + int.from_bytes(record[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(record)):
            ext_type = int.from_bytes(record[pos:pos + 2], "big")
            ext_len = int.from_bytes(record[pos + 2:pos + 4], "big")
            body = record[pos + 4:pos + 4 + ext_len]
            if ext_type == 0 and len(body) >= 5 and body[2] == 0:   # server_name, host_name
                name_len = int.from_bytes(body[3:5], "big")
                return body[5:5 + name_len].decode("ascii", errors="replace").rstrip(".").lower() or None
            pos += 4 + ext_len
    except IndexError:
        return None
    return None


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                or addr.is_reserved or addr.is_unspecified)


# A ClientHello bigger than this is either garbage or not a ClientHello.
_MAX_HELLO = 16 * 1024
_MAX_REQUEST_HEAD = 8 * 1024
# Lookups that name no destination: reverse DNS (a device asking who an
# address is -- often its own), multicast DNS on the local link, and the
# resolver's search-domain retries ("digg.com.localdomain").
_NOT_A_DESTINATION = (".in-addr.arpa", ".ip6.arpa", ".local", ".localdomain")
# The longest a DNS name can be. Anything longer names no destination, and
# keeping it would let a single entry of the watch's bounded state be KBs.
_MAX_NAME = 253


# Flows a live capture never sees finish (a ClientHello whose rest was
# dropped) are capped: past this many, the oldest unfinished one is dropped.
_MAX_PENDING_FLOWS = 1024


class Recent:
    """A set that keeps only its `limit` most recently added items, dropping
    the oldest first."""

    def __init__(self, limit: int):
        self.limit = limit
        self._items: OrderedDict = OrderedDict()

    def add(self, item) -> None:
        self._items[item] = None
        self._items.move_to_end(item)
        if len(self._items) > self.limit:
            self._items.popitem(last=False)

    def update(self, items) -> None:
        for item in items:
            self.add(item)

    def __contains__(self, item) -> bool:
        return item in self._items

    def __len__(self) -> int:
        return len(self._items)


class Extractor:
    """Reads packets one at a time and keeps what each device contacted.
    `extract_domains` feeds it a capture file and keeps everything. `drift
    watch` feeds it a live interface with a `limit`: it checks the evidence
    when a window ends or once `full()`, then calls `forget()`, so memory
    stays bounded however long it runs."""

    def __init__(self, limit: int | None = None):
        from scapy.layers.dns import DNS  # imported here, not at module load, so
        from scapy.layers.inet import IP, TCP, UDP  # importing drift.claims/drift.check
        from scapy.layers.inet6 import IPv6  # never requires scapy at all
        from scapy.layers.l2 import Ether
        from scapy.packet import Raw
        self._layers = (DNS, IP, TCP, UDP, IPv6, Ether, Raw)
        self.limit = limit
        # Evidence, until forget(); `size` counts its entries.
        self.result: dict[str, dict] = {}         # device -> the names it looked up or used
        self.contacted: dict[str, set[str]] = {}  # device -> public destinations it opened a flow to
        self.macs: dict[str, str] = {}            # first MAC seen sending from each IP
        self.size = 0
        # Kept across forget(), the `limit` most recent of each, so an address a
        # device looked up in an earlier window is still not a direct contact.
        # Recency is when the lookup happened, not when the address was last
        # used: a lookup older than the last `limit` no longer covers it.
        self.resolved = Recent(limit) if limit is not None else set()  # (owner, address): see assemble
        self.named = Recent(limit) if limit is not None else set()     # (device, dst) with an SNI/Host
        self.hellos: OrderedDict[tuple, bytearray] = OrderedDict()  # TCP flow -> ClientHello so far
        self.heads: OrderedDict[tuple, bytearray] = OrderedDict()   # TCP flow -> HTTP request head so far

    def full(self) -> bool:
        return self.limit is not None and self.size >= self.limit

    def forget(self) -> None:
        """Drop the evidence a check has used: lookups, names and unfinished
        flows are kept."""
        self.result, self.contacted, self.macs, self.size = {}, {}, {}, 0

    def _add(self, found: set[str], value: str) -> None:
        if value not in found:
            found.add(value)
            self.size += 1

    def _bucket(self, ip: str) -> dict:
        return self.result.setdefault(ip, {"dns": set(), "http": set(), "sni": set()})

    @staticmethod
    def _pending(flows: OrderedDict, flow: tuple) -> bytearray:
        """The bytes gathered so far on an unfinished flow. Dropping the
        oldest loses only that flow's name: its address then counts as a
        direct contact unless the device looked it up, so nothing goes
        unchecked."""
        if flow not in flows:
            if len(flows) >= _MAX_PENDING_FLOWS:
                flows.popitem(last=False)
            flows[flow] = bytearray()
        return flows[flow]

    def feed(self, pkt) -> None:
        DNS, IP, TCP, UDP, IPv6, Ether, Raw = self._layers
        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
        elif IPv6 in pkt:
            src, dst = pkt[IPv6].src, pkt[IPv6].dst
        else:
            return

        if Ether in pkt and src not in self.macs:
            self.macs[src] = pkt[Ether].src.lower()
            self.size += 1

        if DNS in pkt:
            dns = pkt[DNS]
            if dns.qr == 0 and dns.qd:
                # qd is a PacketListField in current scapy; indexed, not
                # treated as one record.
                qname = dns.qd[0].qname
                if isinstance(qname, bytes):
                    qname = qname.decode("ascii", errors="replace")
                qname = qname.rstrip(".").lower()
                if len(qname) <= _MAX_NAME and not qname.endswith(_NOT_A_DESTINATION):
                    self._add(self._bucket(src)["dns"], qname)
            elif dns.qr == 1:
                # Owned by the address it was sent to and, where the frame has a
                # MAC, by that MAC over this address family (see assemble).
                owners = (dst, (pkt[Ether].dst.lower(), ":" in dst)) if Ether in pkt else (dst,)
                for i in range(dns.ancount or 0):
                    try:
                        rr = dns.an[i]
                    except (IndexError, TypeError):
                        break
                    if getattr(rr, "type", None) in (1, 28):  # A, AAAA
                        self.resolved.update((owner, str(rr.rdata)) for owner in owners)
            return  # DNS traffic itself is never a "direct IP" contact

        if TCP in pkt:
            tcp = pkt[TCP]
            if tcp.flags & 0x02 and not tcp.flags & 0x10 and _is_public(dst):  # SYN, not SYN-ACK
                self._add(self.contacted.setdefault(src, set()), dst)
            if Raw not in pkt:
                return
            data = bytes(pkt[Raw])
            flow = (src, tcp.sport, dst, tcp.dport)
            if flow in self.hellos or data[:2] == b"\x16\x03":
                buf = self._pending(self.hellos, flow)
                buf += data
                need = 5 + int.from_bytes(buf[3:5], "big") if len(buf) >= 5 else _MAX_HELLO
                if len(buf) >= need or len(buf) >= _MAX_HELLO:
                    # In-order reassembly only, no retransmit or
                    # out-of-order handling; enough for a ClientHello.
                    sni = parse_client_hello_sni(bytes(self.hellos.pop(flow)))
                    if sni and len(sni) <= _MAX_NAME:
                        self._add(self._bucket(src)["sni"], sni)
                        self.named.add((src, dst))
                return
            if flow in self.heads or data.startswith(
                    (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"PATCH ", b"OPTIONS ")):
                buf = self._pending(self.heads, flow)
                buf += data
                if b"\r\n\r\n" not in buf and len(buf) < _MAX_REQUEST_HEAD:
                    return  # the rest of the header is in the next segment
                host = (_parse_host_header(bytes(self.heads.pop(flow))) or "").split(":")[0].lower()
                if 0 < len(host) <= _MAX_NAME:
                    self._add(self._bucket(src)["http"], host)
                    self.named.add((src, dst))
        elif UDP in pkt and _is_public(dst) and pkt[UDP].dport not in (53, 67, 68, 123, 5353):
            self._add(self.contacted.setdefault(src, set()), dst)

    def report(self) -> dict[str, dict]:
        return assemble(self.result, self.contacted, self.resolved, self.named, self.macs)


def extract_domains(pcap_path: str) -> dict[str, dict]:
    """Returns {source_ip: {"mac", "dns", "http", "sni", "direct_ips"}},
    every list sorted for deterministic output."""
    from scapy.all import PcapReader

    extractor = Extractor()
    # Streamed, not rdpcap(): a multi-GB capture from a real network tap
    # shouldn't have to fit in memory. The file is opened here, not by
    # scapy, because scapy's reader raises on a non-pcap file from inside
    # its constructor without closing the handle it opened (a locked file
    # on Windows).
    with open(pcap_path, "rb") as f, PcapReader(f) as packets:
        for pkt in packets:
            extractor.feed(pkt)
    return extractor.report()


def assemble(names: dict[str, dict], contacted: dict[str, set], resolved: Container[tuple],
             named: Container[tuple[str, str]], macs: dict[str, str]) -> dict[str, dict]:
    """The per-device report every reader produces, pcap or Zeek.

    A device is anything that initiated something: a DNS query, a named
    connection, or a flow to a public address. Servers only answering
    never appear here. A direct IP contact is a public destination the
    device opened a flow to that no SNI or Host header of its own named
    and no DNS answer to the device handed out: an answer to its address,
    or one its MAC received over the other address family, since a
    dual-stack device may ask over IPv6 and connect over IPv4. An answer
    to another address of the same family behind the same MAC does not
    count: behind a router or an extender, that is another device.
    """
    out = {}
    for ip in set(names) | set(contacted):
        v = names.get(ip, {"dns": (), "http": (), "sni": ()})
        mac = macs.get(ip)
        other_family = (mac, ":" not in ip)
        direct = sorted(d for d in contacted.get(ip, ())
                        if (ip, d) not in resolved and (other_family, d) not in resolved and (ip, d) not in named)
        out[ip] = {"mac": mac, "dns": sorted(v["dns"]), "http": sorted(v["http"]),
                   "sni": sorted(v["sni"]), "direct_ips": direct}
    return out
