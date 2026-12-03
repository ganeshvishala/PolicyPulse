"""AlgoSec AFA policy export reader (CSV, XLSX, or HTML saved as .xls).

Columns are found by header aliases (config: algosec.columns). Only
rule_name is required. The header row is searched in the first 30 rows.
Rows with an empty rule name AND empty device are treated as
continuation lines of the rule above (multi-row cells).        # VERIFY
"""
from __future__ import annotations

import csv
import io
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .xlsxio import read_workbook

FIELDS = ["device", "rule_name", "comment", "source", "destination",
          "service", "action", "hits", "last_hit"]


class ExportError(ValueError):
    pass


@dataclass
class Rule:
    device: str = ""
    rule_name: str = ""
    comment: str = ""
    source: str = ""
    destination: str = ""
    service: str = ""
    action: str = ""
    hits: object = None
    last_hit: object = None
    row: int = 0
    sheet: str = ""


def _norm(h):
    return re.sub(r"\s+", " ", str(h or "")).strip().lower()


def _read_csv(path):
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8-sig", errors="replace")
    try:
        dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    return [("CSV", [row for row in csv.reader(io.StringIO(text), dialect)])]


def _find_header(rows, aliases):
    want = {f: {_norm(a) for a in aliases.get(f, [])} for f in FIELDS}
    for i, row in enumerate(rows[:30]):
        cells = [_norm(c) for c in row]
        if not any(c in want["rule_name"] for c in cells):
            continue
        cols = {}
        for f in FIELDS:
            for ci, c in enumerate(cells):
                if c in want[f] and ci not in cols.values():
                    cols[f] = ci
                    break
        return i, cols
    return None, None


def _cell(row, ci):
    if ci is None or ci >= len(row):
        return None
    return row[ci]


def _num(v):
    """'1,234' / '120' -> int; anything else unchanged."""
    if isinstance(v, str) and re.fullmatch(r"\s*\d[\d,]*\s*", v):
        return int(v.replace(",", "").strip())
    return v


def _txt(v):
    return "" if v is None else str(v).strip()


def read_algosec(path, cfg) -> (List[Rule], List[str]):
    """Rules and a list of warnings."""
    if not os.path.isfile(path):
        raise ExportError("AlgoSec export not found: %s" % path)
    aliases = cfg["algosec"]["columns"]
    book = _read_csv(path) if path.lower().endswith((".csv", ".txt")) else read_workbook(path)
    rules, warnings, used = [], [], False
    for sheet, rows in book:
        h, cols = _find_header(rows, aliases)
        if h is None:
            continue
        used = True
        missing = [f for f in FIELDS if f not in cols and f not in ("hits", "last_hit")]
        if missing:
            warnings.append("%s: no column for %s (left blank; add the header name to "
                            "algosec.columns in config.yaml)" % (sheet, ", ".join(missing)))
        for r_i, row in enumerate(rows[h + 1:], start=h + 2):
            vals = {f: _cell(row, cols.get(f)) for f in FIELDS}
            if not any(_txt(v) for v in vals.values()):
                continue
            if not _txt(vals["rule_name"]) and not _txt(vals["device"]) and rules:
                prev = rules[-1]
                for f in ("source", "destination", "service", "comment"):
                    if _txt(vals[f]):
                        cur = getattr(prev, f)
                        setattr(prev, f, (cur + "\n" if cur else "") + _txt(vals[f]))
                continue
            rules.append(Rule(device=_txt(vals["device"]), rule_name=_txt(vals["rule_name"]),
                              comment=_txt(vals["comment"]), source=_txt(vals["source"]),
                              destination=_txt(vals["destination"]), service=_txt(vals["service"]),
                              action=_txt(vals["action"]), hits=_num(vals["hits"]),
                              last_hit=vals["last_hit"], row=r_i, sheet=sheet))
    if not used:
        raise ExportError("no header row with a rule-name column found in %s. Add your "
                          "header name to algosec.columns.rule_name in config.yaml"
                          % os.path.basename(path))
    return rules, warnings
