# Changelog

## 0.5.0 - unreleased

### Breaking

- `--json` prints a versioned report, `{"schema_version": 1, "status": ..., "results": [...]}`, instead of a bare list, and each result gains `seen`. The shape is documented in the README for scripts and invariant.
- Exit codes: `0` every device passed, `1` a device failed, `2` nothing failed but something is unverified or drift could not run. Unverified runs used to exit `0`, and errors and crashes `1`. `--allow-unverified` exits `0` when nothing failed.
- `--notify` alerts whenever a run does not pass, not only when a device fails, and posts a summary only: the full per-device results, including bystander devices' domains, are no longer sent.

### Added

- `drift watch`: live capture on a network interface, checked every `--window` seconds, printing and notifying each new violation once. It reads packets with the same code as `drift check`, `--rounds` runs end with the same exit codes, and Ctrl-C exits 130. Memory stays flat however long it runs: each window's evidence is dropped once checked, a busy window is checked early, and what it keeps across windows is capped at the 50,000 most recent entries of each kind. `tests/test_soak.py` checks the memory trend over 24,000 packets that never repeat.
- A declared device that never appears in the traffic is reported as `unverified`, so a mistyped MAC or a dead capture no longer passes.

### Fixed

- DNS answers count only for the device that received them (by its address, or by its MAC across address families in a capture), so one device's lookup no longer hides another device's hardcoded-IP contact.
- A device whose IP and MAC match two different claims entries is `unverified`, instead of being checked against the IP's entry alone.
- The webhook URL's host is parsed, so `http://localhost.evil.example` is no longer taken for localhost.
- Unfinished TLS and HTTP flows are dropped oldest-first past 1,024 instead of all at once.
- A name longer than 253 characters (the DNS maximum) is ignored in every reader; the address it was sent to is still checked as a direct contact.
- Docs: Encrypted Client Hello is listed among the limits, and the README opens with the pitch, the demo, one command and the limits.

## 0.4.1 - 2026-10-16

- Documentation: a demo of real output at the top of the README, a security policy, a changelog, and issue templates.

## 0.4.0 - 2026-10-15

- Read Zeek logs as well as captures.
- Alerts on failure with `--notify`.

## 0.3.0 - 2026-09-27

- `drift learn` records only real destinations.

## 0.2.0 - 2026-09-26

- TLS SNI, direct-IP contacts, MAC-keyed devices, RFC 8520 MUD files, and `drift learn`.

## 0.1.1 - 2026-09-26

- Wildcard allow-list entries; captures are streamed.

## 0.1.0 - 2026-09-10

- First release.
