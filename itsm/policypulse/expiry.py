"""Expiry resolution: FIELD -> SHEET -> TEXT -> NONE. First match wins.
Never guesses: conflicting evidence gives UNKNOWN with a note.

Dates are Indian day-first: dd-mm-yyyy, dd/mm/yyyy, dd-Mon-yyyy, yyyy-mm-dd.
"""
from __future__ import annotations

import datetime as _dt
import glob
import os
import re
from dataclasses import dataclass
from typing import List, Optional

from .xlsxio import UnsupportedFormat, read_workbook

PERMANENT, TEMPORARY, UNKNOWN = "PERMANENT", "TEMPORARY", "UNKNOWN"
FIELD, SHEET, TEXT, NONE = "FIELD", "SHEET", "TEXT", "NONE"

_MON = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}
_DATE_RES = [
    ("dmy", re.compile(r"(?<!\d)(\d{1,2})([-/])(\d{1,2})\2(\d{4})(?!\d)")),
    ("dMy", re.compile(r"(?<!\d)(\d{1,2})[-\s/]?(jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec)[a-z]*[-\s/,]*(\d{4})(?!\d)", re.I)),
    ("ymd", re.compile(r"(?<!\d)(\d{4})-(\d{1,2})-(\d{1,2})(?!\d)")),
]

SHEET_HEADER_RE = re.compile(r"(validity|expiry|expire|permanent|temporary|valid\s*till|end\s*date)", re.I)
_PERM_RE = re.compile(r"(?<!non-)(?<!non )(?<!not )\bpermanent(ly)?\b", re.I)
_TEMP_RE = re.compile(r"\b(temporary|temporarily|till|until|up\s*to|upto|valid\s*up\s*to|valid\s*upto|for\s+\d+\s+days?)\b", re.I)
_DATE_WINDOW = 80     # a TEXT date must follow a temporary keyword within this many chars


def find_dates(text) -> List[_dt.date]:
    """Valid dates in text, in order. Impossible dates (31-02-2026) skipped."""
    if not text:
        return []
    text = str(text)
    found, taken = [], []
    for kind, rx in _DATE_RES:
        for m in rx.finditer(text):
            if any(a < m.end() and m.start() < b for a, b in taken):
                continue
            try:
                if kind == "dmy":
                    d = _dt.date(int(m.group(4)), int(m.group(3)), int(m.group(1)))
                elif kind == "dMy":
                    d = _dt.date(int(m.group(3)), _MON[m.group(2).lower()[:3]], int(m.group(1)))
                else:
                    d = _dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            except ValueError:
                continue
            taken.append((m.start(), m.end()))
            found.append((m.start(), d))
    return [d for _, d in sorted(found)]


# All portal timestamps are shown in one fixed time zone, IST (+05:30) by
# default, whatever the computer's own clock setting (config:
# timezone_offset_minutes). set_timezone_offset() is called at start-up.
TZ_OFFSET = _dt.timedelta(minutes=330)


def set_timezone_offset(minutes):
    global TZ_OFFSET
    TZ_OFFSET = _dt.timedelta(minutes=int(minutes))


def epoch_ms_local(ms):
    """SMAX epoch milliseconds -> naive datetime in the display time zone
    (IST by default), so 31-12 00:00 IST stays 31-12."""
    return _dt.datetime(1970, 1, 1) + _dt.timedelta(milliseconds=ms) + TZ_OFFSET


def now_local():
    return _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None) + TZ_OFFSET


def to_date(v) -> Optional[_dt.date]:
    """datetime/date/epoch-ms/ISO/day-first text -> date, else None."""
    if v is None or v == "":
        return None
    if isinstance(v, _dt.datetime):
        return v.date()
    if isinstance(v, _dt.date):
        return v
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        if v > 1e11:                                   # epoch milliseconds
            return epoch_ms_local(v).date()
        return None
    s = str(v).strip()
    if re.fullmatch(r"\d{12,13}", s):
        return epoch_ms_local(int(s)).date()
    if re.match(r"^\d{4}-\d{2}-\d{2}T", s):
        from .metadata import to_datetime
        d = to_datetime(s)
        return d.date() if d else None
    ds = find_dates(s)
    return ds[0] if len(ds) == 1 else (max(ds) if ds else None)


@dataclass
class Expiry:
    expiry_type: str = UNKNOWN
    expiry_date: Optional[_dt.date] = None
    expiry_source: str = NONE
    note: str = ""


def from_field(type_value, date_value) -> Optional[Expiry]:
    t = str(type_value or "").strip().lower()
    d = to_date(date_value)
    if t:
        if "perman" in t:
            if d:
                return Expiry(UNKNOWN, d, FIELD, "type field says permanent but an expiry date is set")
            return Expiry(PERMANENT, None, FIELD)
        if "tempor" in t:
            return Expiry(TEMPORARY, d, FIELD, "" if d else "temporary, no expiry date in field")
    if d:
        # VERIFY: a filled expiry-date field is taken to mean TEMPORARY
        return Expiry(TEMPORARY, d, FIELD)
    return None


def sheet_paths(ticket, sheets_dir) -> List[str]:
    """<TICKET>.xlsx and <TICKET>_1.xlsx ... (also .xlsm/.xls)."""
    if not sheets_dir or not ticket:
        return []
    out = []
    for ext in ("xlsx", "xlsm", "xls"):
        p = os.path.join(sheets_dir, "%s.%s" % (ticket, ext))
        if os.path.isfile(p):
            out.append(p)
        out.extend(sorted(glob.glob(os.path.join(sheets_dir, "%s_[0-9]*.%s" % (ticket, ext))),
                          key=lambda x: int(re.search(r"_(\d+)\.", x).group(1))))
    return out


def from_sheets(paths) -> (Optional[Expiry], List[str]):
    """Look for an expiry/validity column in any sheet of the files."""
    notes, dates, perm, temp, hit = [], [], False, False, False
    for p in paths:
        try:
            book = read_workbook(p)
        except (UnsupportedFormat, OSError, ValueError) as e:
            notes.append("%s: %s" % (os.path.basename(p), e))
            continue
        except Exception as e:                       # corrupt workbook
            notes.append("%s: unreadable (%s)" % (os.path.basename(p), type(e).__name__))
            continue
        for _name, rows in book:
            for r_i, row in enumerate(rows[:20]):
                cols = [c for c, v in enumerate(row)
                        if isinstance(v, str) and SHEET_HEADER_RE.search(v)]
                if not cols:
                    continue
                for row2 in rows[r_i + 1:]:
                    for c in cols:
                        v = row2[c] if c < len(row2) else None
                        if v is None or v == "":
                            continue
                        if isinstance(v, (_dt.date, _dt.datetime)):
                            dates.append(to_date(v)); hit = True
                            continue
                        s = str(v)
                        ds = find_dates(s)
                        if ds:
                            dates.extend(ds); hit = True
                        if _PERM_RE.search(s):
                            perm = True; hit = True
                        elif re.search(r"tempor", s, re.I):
                            temp = True; hit = True
                break            # first header row of this sheet only
    if not hit:
        return None, notes
    if perm and (dates or temp):
        return Expiry(UNKNOWN, max(dates) if dates else None, SHEET,
                      "sheet has both permanent and temporary/dated rows - review"), notes
    if dates:
        return Expiry(TEMPORARY, max(dates), SHEET), notes
    if perm:
        return Expiry(PERMANENT, None, SHEET), notes
    return Expiry(TEMPORARY, None, SHEET, "sheet says temporary but gives no date"), notes


def from_text(title, description) -> (Optional[Expiry], str):
    text = "%s\n%s" % (title or "", description or "")
    perm = bool(_PERM_RE.search(text))
    near = []
    for m in _TEMP_RE.finditer(text):
        near.extend(find_dates(text[m.end(): m.end() + _DATE_WINDOW]))
    temp_kw = bool(_TEMP_RE.search(text))
    if perm and near:
        return Expiry(UNKNOWN, max(near), TEXT,
                      "text says permanent and gives a temporary end date - review"), ""
    if perm:
        return Expiry(PERMANENT, None, TEXT), ""
    if near:
        return Expiry(TEMPORARY, max(near), TEXT), ""
    if temp_kw:
        return None, "text has a temporary keyword but no date after it"
    return None, ""


def resolve_expiry(type_value=None, date_value=None, sheet_files=None,
                   title=None, description=None) -> Expiry:
    """FIELD -> SHEET -> TEXT -> NONE (UNKNOWN). Records the source."""
    e = from_field(type_value, date_value)
    if e:
        return e
    notes = []
    e, n = from_sheets(sheet_files or [])
    notes.extend(n)
    if e:
        if notes:
            e.note = "; ".join([e.note] + notes if e.note else notes)
        return e
    e, n = from_text(title, description)
    if n:
        notes.append(n)
    if e:
        if notes:
            e.note = "; ".join([e.note] + notes if e.note else notes)
        return e
    return Expiry(UNKNOWN, None, NONE, "; ".join(notes))
