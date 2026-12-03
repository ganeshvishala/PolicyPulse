"""TicketDetails and its export to output/ticket_details.xlsx."""
from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, List, Optional

from . import expiry as _X
from .expiry import epoch_ms_local
from .xlsxio import write_workbook


@dataclass
class TicketDetails:
    ticket: str
    portal: str                                  # BMC | SMAX
    title: str = ""
    description: str = ""
    status: str = ""
    owner_name: str = ""
    owner_email: str = ""                        # PII: local files only
    requested_by: str = ""
    assignee_group: str = ""
    created: Optional[_dt.datetime] = None
    scheduled_start: Optional[_dt.datetime] = None
    scheduled_end: Optional[_dt.datetime] = None
    expiry_type: str = "UNKNOWN"                 # PERMANENT | TEMPORARY | UNKNOWN
    expiry_date: Optional[_dt.date] = None
    expiry_source: str = "NONE"                  # FIELD | SHEET | TEXT | NONE
    raw: Dict[str, Any] = field(default_factory=dict)
    expiry_note: str = ""
    found: bool = True                           # False: not on the portal
    fetched_at: str = ""
    mode: str = "LIVE"                           # LIVE | SIMULATED


_DT_FIELDS = ("created", "scheduled_start", "scheduled_end")


def to_datetime(v) -> Optional[_dt.datetime]:
    """SMAX epoch ms, BMC ISO-8601 ('2026-12-03T10:00:00.000+0000'), or
    a datetime. Returned naive in the display time zone (IST by default;
    config timezone_offset_minutes). Unknown formats -> None."""
    if v is None or v == "":
        return None
    if isinstance(v, _dt.datetime):
        return v
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return epoch_ms_local(v) if v > 1e11 else None
    s = str(v).strip()
    if re.fullmatch(r"\d{12,13}", s):
        return epoch_ms_local(int(s))
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$", s)
    if m:
        d = _dt.datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
        tz = m.group(3)
        if tz:
            off = _dt.timedelta(0) if tz == "Z" else \
                (1 if tz[0] == "+" else -1) * _dt.timedelta(hours=int(tz[1:3]), minutes=int(tz[-2:]))
            d = d - off + _X.TZ_OFFSET               # -> UTC -> display time zone
        return d
    return None


def get_path(record, name):
    """Value of a field: 'A.B' looks in properties['A.B'], then nested
    related properties (SMAX returns related persons separately)."""
    if not name:
        return None
    if name in record:
        return record[name]
    cur = record
    for part in name.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _s(v):
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return str(v).strip()


def build_details(ticket, portal, record, fieldmap, mode="LIVE"):
    """Map a raw portal record into TicketDetails using fieldmap
    (TicketDetails field -> portal field). Expiry is resolved separately."""
    g = lambda k: get_path(record, fieldmap.get(k, ""))
    d = TicketDetails(
        ticket=ticket, portal=portal,
        title=_s(g("title")), description=_s(g("description")),
        status=_s(g("status")), owner_name=_s(g("owner_name")),
        owner_email=_s(g("owner_email")), requested_by=_s(g("requested_by")),
        assignee_group=_s(g("assignee_group")),
        created=to_datetime(g("created")),
        scheduled_start=to_datetime(g("scheduled_start")),
        scheduled_end=to_datetime(g("scheduled_end")),
        raw=record, mode=mode,
        fetched_at=_dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%dT%H:%M:%SZ"))
    if not d.owner_name and not d.owner_email:
        # never invent an owner; requested-by is reported in its own column
        pass
    return d


def details_to_dict(d: TicketDetails) -> dict:
    out = asdict(d)
    for k in _DT_FIELDS:
        out[k] = d.__dict__[k].isoformat() if d.__dict__[k] else None
    out["expiry_date"] = d.expiry_date.isoformat() if d.expiry_date else None
    return out


def details_from_dict(x: dict) -> TicketDetails:
    names = {f.name for f in fields(TicketDetails)}
    kw = {k: v for k, v in x.items() if k in names}
    for k in _DT_FIELDS:
        kw[k] = _dt.datetime.fromisoformat(kw[k]) if kw.get(k) else None
    kw["expiry_date"] = _dt.date.fromisoformat(kw["expiry_date"]) if kw.get("expiry_date") else None
    return TicketDetails(**kw)


DETAIL_COLUMNS = ["ticket", "portal", "title", "description", "status",
                  "owner_name", "owner_email", "requested_by", "assignee_group",
                  "created", "scheduled_start", "scheduled_end", "expiry_type",
                  "expiry_date", "expiry_source", "expiry_note", "found",
                  "fetched_at", "mode", "raw"]


def export_details_xlsx(details: List[TicketDetails], path):
    rows = []
    for d in details:
        r = []
        for c in DETAIL_COLUMNS:
            v = getattr(d, c)
            if c == "raw":
                v = json.dumps(v, ensure_ascii=False, default=str, sort_keys=True)
            r.append(v)
        rows.append(r)
    return write_workbook(path, [("Ticket_Details", DETAIL_COLUMNS, rows)])
