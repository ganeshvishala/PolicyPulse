"""PII masking, the audit trail (audit.csv) and console output.

owner_email is personal data: it may be written to local report files and
the local cache, but never to the console or audit.csv unmasked.
Passwords and session tokens are never written anywhere.
"""
from __future__ import annotations

import csv
import datetime as _dt
import getpass
import os
import re
import sys
import threading

_EMAIL = re.compile(r"([A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]*@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
_SECRETS = [
    re.compile(r"(LWSSO_COOKIE_KEY=)[^;\s]+", re.I),
    re.compile(r"(AR-JWT\s+)\S+", re.I),
    re.compile(r"((?:password|passwd|pwd|token)[\"']?\s*[:=]\s*[\"']?)[^\"'&\s,}]+", re.I),
]


def mask_email(email):
    """a.person@bank.example -> a***@bank.example ; '' stays ''."""
    if not email:
        return ""
    email = str(email).strip()
    if "@" not in email:
        return "***"
    local, dom = email.rsplit("@", 1)
    return (local[:1] or "*") + "***@" + dom


_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
                   r"|(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{0,4}::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{0,4})"
                   r"(?![0-9A-Fa-f:])")
_PHONE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[\s-]?)?(?:\(?0?\d{2,5}\)?[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"
                    r"|(?<![\w+])\+\d{1,3}[\s-]?\d[\d\s-]{6,}\d(?!\d)")


def mask_sample(value, limit=60):
    """A field value made safe to show during discovery: e-mails, phone
    numbers, IP addresses and secrets masked; one line; truncated."""
    if value is None:
        return ""
    s = str(value)
    s = mask_pii(s)
    s = _IPV4.sub("<ip>", s)
    s = _IPV6.sub("<ip>", s)
    s = _PHONE.sub("<phone>", s)
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit - 3] + "..."


def mask_pii(text):
    """Mask e-mail addresses and anything that looks like a secret."""
    s = _EMAIL.sub(lambda m: m.group(1) + "***@" + m.group(2), str(text))
    for rx in _SECRETS:
        s = rx.sub(lambda m: m.group(1) + "***", s)
    return s


def say(msg, stream=None):
    """Console output, always masked."""
    print(mask_pii(msg), file=stream or sys.stdout)
    try:
        (stream or sys.stdout).flush()
    except Exception:
        pass


def warn_loud(msg):
    bar = "!" * 72
    say("%s\nWARNING: %s\n%s" % (bar, msg, bar), stream=sys.stderr)


class AuditLog(object):
    """Append-only CSV audit trail. Thread-safe. Details are masked."""
    FIELDS = ["timestamp_utc", "run_id", "os_user", "mode", "portal",
              "action", "ticket", "outcome", "http_status", "detail"]

    def __init__(self, path, mode="LIVE", run_id=None):
        self.path = path
        self.mode = mode
        self.run_id = run_id or _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None).strftime("%Y%m%dT%H%M%SZ")
        self._lock = threading.Lock()
        try:
            self.os_user = getpass.getuser()
        except Exception:
            self.os_user = ""
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)

    def write(self, portal, action, ticket="", outcome="OK", http_status="", detail=""):
        row = {
            "timestamp_utc": _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "run_id": self.run_id, "os_user": self.os_user, "mode": self.mode,
            "portal": portal, "action": action, "ticket": ticket,
            "outcome": outcome, "http_status": http_status,
            "detail": mask_pii(detail)[:500],
        }
        with self._lock:
            new = not os.path.exists(self.path) or os.path.getsize(self.path) == 0
            with open(self.path, "a", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=self.FIELDS)
                if new:
                    w.writeheader()
                w.writerow(row)


class NullAudit(object):
    def write(self, *a, **k):
        pass
