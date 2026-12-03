"""Configuration: built-in defaults merged with config.yaml (or .json).

The bank laptop has no pip, so there is no PyYAML. load_config() reads the
small YAML subset that config.yaml uses: nested "key: value" mappings
(2-space indents), "- item" lists of scalars, inline [a, b] lists, quoted
strings, true/false/null, numbers and # comments. Anything fancier
(anchors, multi-line strings, flow mappings) is rejected with a clear
error instead of being half-read.
"""
from __future__ import annotations

import copy
import json
import os
import re

# Every value marked VERIFY must be checked against your own portal before
# a live run. Base URLs and tenant IDs are placeholders on purpose.
DEFAULTS = {
    "output_dir": "output",
    "sheets_dir": "",          # "" = <output_dir>/sheets; may point at your RFC sheet folder
    "audit_csv": "",           # "" = <output_dir>/audit.csv
    "cache_hours": 24,
    "workers": 4,              # parallel ticket fetches per portal (bounded)
    "expiring_days": 30,
    "timezone_offset_minutes": 330,   # dates shown in IST (+05:30)
    "daily": {
        "inbox": "",            # folder of .txt/.csv ticket lists, or one list file
        "algosec_dir": "",      # folder holding AlgoSec exports (newest is used)
        "keep_days": 30,        # dated output folders and logs kept this long
        "lock_stale_hours": 6,  # a lock older than this is treated as left over
        "log_dir": "logs",      # run_daily.bat writes daily_<date>.log here
    },
    "http": {
        "timeout": 30,
        "download_timeout": 120,
        "retries": 2,           # transient errors only; never 401/403
        "backoff_seconds": 1.5,
        "max_download_mb": 50,
        "ca_bundle": "",        # path to the bank's CA bundle (PEM)
    },
    "normalizer": {
        "crq_pad": 12,          # CRQ8837 -> CRQ000000008837
        "rfc_pad": 0,           # 0 = keep RFC digits as written
    },
    "smax": {
        "base_url": "https://smax.example.invalid",   # VERIFY: placeholder
        "tenant_id": "000000000",                     # VERIFY: placeholder
        "username": "",
        "use_credential_manager": True,
        "credential_target": "PolicyPulse/SMAX",
        # discover: SMAX layout that returns every field of one record  # VERIFY
        "discover_layout": "FULL_LAYOUT,RequestedByPerson.Name,RequestedByPerson.Email,"
                           "OwnedByPerson.Name,OwnedByPerson.Email",
        # VERIFY: your old smax_fetch.py had no logout. Leave empty to just
        # drop the session locally, or set the path your SMAX uses.
        "logout_path": "",
        "layout": ["Id", "DisplayLabel", "Description", "PhaseId", "Status",
                   "ScheduledStartTime", "ScheduledEndTime",
                   "RequestedByPerson.Name", "RequestedByPerson.Email",
                   "OwnedByPerson.Name", "OwnedByPerson.Email"],
        "custom_fields": [],    # extra *_c fields to fetch, e.g. ExpiryDate_c
        "fields": {             # TicketDetails field -> SMAX property
            "title": "DisplayLabel",
            "description": "Description",
            "status": "Status",
            "phase": "PhaseId",
            "scheduled_start": "ScheduledStartTime",
            "scheduled_end": "ScheduledEndTime",
            "created": "CreateTime",                  # VERIFY
            "owner_name": "OwnedByPerson.Name",
            "owner_email": "OwnedByPerson.Email",
            "requested_by": "RequestedByPerson.Name",
            "requested_by_email": "RequestedByPerson.Email",
            "assignee_group": "",                     # VERIFY: e.g. AssignedToGroup.Name
            "expiry_type": "",                        # VERIFY: custom *_c field
            "expiry_date": "",                        # VERIFY: custom *_c field
        },
    },
    "bmc": {
        "base_url": "https://bmc.example.invalid",    # VERIFY: placeholder
        "username": "",
        "use_credential_manager": True,
        "credential_target": "PolicyPulse/BMC",
        "change_form": "CHG:Infrastructure Change",
        "id_field": "Infrastructure Change ID",
        "fields": {             # TicketDetails field -> BMC field (all VERIFY)
            "title": "Description",
            "description": "Detailed Description",
            "status": "Change Request Status",
            "scheduled_start": "Scheduled Start Date",
            "scheduled_end": "Scheduled End Date",
            "created": "Submit Date",
            "owner_name": "",          # VERIFY: e.g. a customer full-name field
            "owner_email": "",         # VERIFY: your custom owner-email field
            "requested_by": "",        # VERIFY: requested-by name field
            "assignee_group": "",      # VERIFY: e.g. "ASGRP"
            "expiry_type": "",         # VERIFY: rule type field, if any
            "expiry_date": "",         # VERIFY: expiry date field, if any
        },
        # Attachments: work-info entries of the change (all VERIFY)
        "worklog_form": "CHG:WorkLog",
        "worklog_id_field": "Infrastructure Change ID",
        "worklog_entry_id_field": "Request ID",
        "attachment_fields": ["z2AF Work Log01", "z2AF Work Log02",
                              "z2AF Work Log03"],
    },
    "algosec": {
        # header aliases, compared case-insensitively with spaces collapsed
        "columns": {
            "device": ["device", "device name", "firewall", "device_name"],
            "rule_name": ["rule name", "rule_name", "name", "rule"],
            "comment": ["comment", "comments", "description", "rule comment"],
            "source": ["source", "sources"],
            "destination": ["destination", "destinations"],
            "service": ["service", "services"],
            "action": ["action"],
            "hits": ["hits", "hit count", "hits count", "rule hits"],
            "last_hit": ["last hit", "last_hit", "last used", "last hit date"],
        },
    },
}


class ConfigError(ValueError):
    pass


def _strip_comment(line):
    out, q = [], None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _split_inline_list(body):
    items, cur, q = [], [], None
    for ch in body:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur.append(ch)
        elif ch == ",":
            items.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        items.append("".join(cur))
    return [_scalar(x) for x in items]


def _scalar(s):
    s = s.strip()
    if s == "":
        return ""
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        v = s[1:-1]
        if s[0] == '"':
            v = v.replace('\\"', '"').replace("\\\\", "\\")
        else:
            v = v.replace("''", "'")
        return v
    if s.startswith("[") and s.endswith("]"):
        return _split_inline_list(s[1:-1])
    if s[0] in "{&*|>!":
        raise ConfigError("unsupported YAML syntax: %r" % s)
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.match(r"^-?\d+$", s):
        return int(s)
    if re.match(r"^-?\d+\.\d+$", s):
        return float(s)
    return s


def _split_key(content, lineno):
    if content[0] in "\"'":
        q = content[0]
        end = content.find(q, 1)
        if end < 0 or not content[end + 1:].startswith(":"):
            raise ConfigError("line %d: bad quoted key" % lineno)
        return content[1:end], content[end + 2:]
    m = re.match(r"^([^:]+?):(?:\s+(.*)|)$", content)
    if not m:
        raise ConfigError("line %d: expected 'key: value'" % lineno)
    return m.group(1).strip(), (m.group(2) or "")


def parse_yaml_subset(text):
    lines = []
    for n, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ConfigError("line %d: use spaces, not tabs" % n)
        c = _strip_comment(raw)
        if c.strip() in ("", "---"):
            continue
        lines.append((len(c) - len(c.lstrip(" ")), c.strip(), n))

    def block(i, indent):
        if i < len(lines) and lines[i][1].startswith("- "):
            out = []
            while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
                out.append(_scalar(lines[i][1][2:]))
                i += 1
            return out, i
        out = {}
        while i < len(lines) and lines[i][0] == indent:
            _, content, n = lines[i]
            if content.startswith("- "):
                raise ConfigError("line %d: list item where a key was expected" % n)
            key, rest = _split_key(content, n)
            i += 1
            if rest.strip() == "":
                if i < len(lines) and lines[i][0] > indent:
                    val, i = block(i, lines[i][0])
                elif i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
                    val, i = block(i, indent)
                else:
                    val = None
            else:
                val = _scalar(rest)
            out[key] = val
        if i < len(lines) and lines[i][0] > indent:
            raise ConfigError("line %d: unexpected indentation" % lines[i][2])
        return out, i

    if not lines:
        return {}
    data, i = block(0, lines[0][0])
    if i != len(lines):
        raise ConfigError("line %d: unexpected indentation" % lines[i][2])
    return data


def _merge(base, over):
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        elif v is not None:
            base[k] = v
    return base


def load_config(path=None):
    """Defaults merged with the file at `path` (yaml subset or json).
    A missing path returns the defaults."""
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        if not os.path.isfile(path):
            raise ConfigError("config file not found: %s" % path)
        with open(path, "r", encoding="utf-8-sig") as f:
            text = f.read()
        user = json.loads(text) if path.lower().endswith(".json") else parse_yaml_subset(text)
        if not isinstance(user, dict):
            raise ConfigError("config must be a mapping at the top level")
        _merge(cfg, user)
    return cfg
