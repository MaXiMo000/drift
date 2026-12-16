"""One webhook POST when a check does not pass.

The payload is a summary, never the report: `text` (what Slack and
Mattermost read) and `content` (what Discord reads) carry the same lines,
plus the overall `status` and the ids of failed declared devices. A
capture of a shared network holds every bystander's traffic, and none of
that leaves the machine. The URL comes from an environment variable named
on the command line: a webhook URL is a credential, and argv is not a
place for one.
"""
from __future__ import annotations

import ipaddress
import json
import os
import urllib.parse
import urllib.request

from .check import FAIL, PASS, UNVERIFIED, overall


class NotifyError(Exception):
    pass


def summary(results: list[dict]) -> str:
    failed = [r for r in results if r["status"] == FAIL]
    unclaimed = sum(r["status"] == UNVERIFIED and r["seen"] for r in results)
    unseen = sum(not r["seen"] for r in results)
    status = overall(results)
    if status == PASS:
        line = f"drift PASS: all {len(results)} device(s) stayed within their claims"
    elif status == UNVERIFIED:
        line = f"drift UNVERIFIED: no device failed, but {unclaimed + unseen} of {len(results)} could not be checked"
    else:
        line = f"drift FAIL: {len(failed)} of {len(results)} device(s) contacted undeclared destinations"
        for r in failed[:5]:
            where = (r["unexpected_domains"] + r["unexpected_ips"])[:3]
            line += f"\n- {r['device_id']}: {', '.join(where)}"
        if len(failed) > 5:
            line += f"\n- and {len(failed) - 5} more"
    if unclaimed:
        line += f"\n{unclaimed} device(s) had no claims to check against"
    if unseen:
        line += f"\n{unseen} declared device(s) never appeared in the traffic"
    return line[:1900]  # Discord's content limit is 2000


def url_allowed(url: str) -> bool:
    """https to any host; plain http only to this machine, so nothing
    crosses the network unencrypted. The host is parsed, not prefix-matched:
    `http://localhost.evil.example` is not localhost."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:  # e.g. an unclosed [IPv6] bracket
        return False
    if not host:
        return False
    if parts.scheme == "https":
        return True
    if parts.scheme != "http":
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def send(results: list[dict], env_var: str, opener=urllib.request.urlopen) -> None:
    url = os.environ.get(env_var)
    if not url:
        raise NotifyError(f"${env_var} is not set")
    if not url_allowed(url):
        raise NotifyError(f"${env_var} must be an https:// URL (plain http:// only to localhost)")
    text = summary(results)
    body = {"text": text, "content": text, "status": overall(results),
            "failed": [r["device_id"] for r in results if r["status"] == FAIL]}
    try:
        request = urllib.request.Request(url, data=json.dumps(body).encode(),  # noqa: S310 - scheme checked above
                                         headers={"Content-Type": "application/json"}, method="POST")
        with opener(request, timeout=30) as response:
            response.read()
    except Exception as exc:  # noqa: BLE001 -- urllib and http.client raise many types, and their messages can quote the URL
        # Only the status code or the error's type: the URL is a credential.
        raise NotifyError(f"the webhook in ${env_var} did not accept it: "
                          f"{getattr(exc, 'code', '') or type(exc).__name__}") from None
