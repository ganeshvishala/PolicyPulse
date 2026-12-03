"""Excel reading and writing with the standard library only.

Reads: .xlsx/.xlsm (zipfile + ElementTree, dates detected from cell
styles), HTML tables saved as .xls (common in portal/AlgoSec exports).
Legacy binary .xls (BIFF/OLE2) cannot be read without extra packages:
UnsupportedFormat is raised with a "save as .xlsx" hint.
Writes: .xlsx with bold frozen headers, autofilter and real date cells,
saved atomically (.part then rename).
"""
from __future__ import annotations

import datetime as _dt
import html.parser
import io
import os
import re
import zipfile
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as _esc

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = b"PK\x03\x04"
MAX_PART_BYTES = 256 * 1024 * 1024
CELL_MAX = 32767


class UnsupportedFormat(ValueError):
    pass


def detect_excel_kind(path):
    """'xlsx' | 'xlsm' | 'xls' | None, from the file's bytes (not its name)."""
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return None
    if head == OLE2_MAGIC:
        return "xls"
    if head[:4] == ZIP_MAGIC:
        try:
            with zipfile.ZipFile(path) as z:
                names = set(z.namelist())
                if "[Content_Types].xml" not in names or "xl/workbook.xml" not in names:
                    return None
                ct = z.read("[Content_Types].xml")
                return "xlsm" if b"macroEnabled" in ct else "xlsx"
        except (zipfile.BadZipFile, OSError, KeyError):
            return None
    return None


# ---------------------------------------------------------------- reading
def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _safe_xml(z, name):
    info = z.getinfo(name)
    if info.file_size > MAX_PART_BYTES:
        raise UnsupportedFormat("%s is too large to read safely" % name)
    data = z.read(name)
    head = data[:65536].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise UnsupportedFormat("%s contains a DTD; refused" % name)
    return data


_BUILTIN_DATE_FMTS = set(range(14, 23)) | {45, 46, 47}


def _is_date_format(code):
    c = re.sub(r'"[^"]*"|\[[^\]]*\]|\\.', "", code or "").lower()
    return bool(re.search(r"[dmy]", c)) and not re.fullmatch(r"[#0.,%e+\-\s]*", c)


def _excel_date(serial, date1904):
    base = _dt.datetime(1904, 1, 1) if date1904 else _dt.datetime(1899, 12, 30)
    try:
        d = base + _dt.timedelta(days=float(serial))
    except (OverflowError, ValueError):
        return serial
    return d


def _col_index(ref):
    n = 0
    for ch in ref:
        if ch.isalpha():
            n = n * 26 + (ord(ch.upper()) - 64)
        else:
            break
    return n - 1


def _read_xlsx(path):
    out = []
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        wb = ET.fromstring(_safe_xml(z, "xl/workbook.xml"))
        date1904 = any(_local(e.tag) == "workbookPr" and
                       e.get("date1904") in ("1", "true") for e in wb.iter())
        rels = {}
        if "xl/_rels/workbook.xml.rels" in names:
            for r in ET.fromstring(_safe_xml(z, "xl/_rels/workbook.xml.rels")):
                rels[r.get("Id")] = r.get("Target")
        shared = []
        if "xl/sharedStrings.xml" in names:
            for si in ET.fromstring(_safe_xml(z, "xl/sharedStrings.xml")):
                parts = []
                for ch in si:              # <t> or rich-text <r><t>; skip <rPh>
                    if _local(ch.tag) == "t":
                        parts.append(ch.text or "")
                    elif _local(ch.tag) == "r":
                        parts.extend(t.text or "" for t in ch if _local(t.tag) == "t")
                shared.append("".join(parts))
        date_styles = set()
        if "xl/styles.xml" in names:
            st = ET.fromstring(_safe_xml(z, "xl/styles.xml"))
            custom = {}
            for e in st.iter():
                if _local(e.tag) == "numFmt":
                    custom[int(e.get("numFmtId"))] = e.get("formatCode")
            for e in st:
                if _local(e.tag) == "cellXfs":
                    for i, xf in enumerate(e):
                        fid = int(xf.get("numFmtId") or 0)
                        if fid in _BUILTIN_DATE_FMTS or (fid in custom and _is_date_format(custom[fid])):
                            date_styles.add(i)
        for sh in wb.iter():
            if _local(sh.tag) != "sheet":
                continue
            rid = next((v for k, v in sh.attrib.items() if k.endswith("}id")), None)
            target = rels.get(rid, "")
            target = target.lstrip("/")
            if not target.startswith("xl/"):
                target = "xl/" + target
            if target not in names:
                continue
            rows = []
            root = ET.fromstring(_safe_xml(z, target))
            for row in root.iter():
                if _local(row.tag) != "row":
                    continue
                r_idx = int(row.get("r") or (len(rows) + 1)) - 1
                while len(rows) < r_idx:
                    rows.append([])
                cells = []
                for c in row:
                    if _local(c.tag) != "c":
                        continue
                    ci = _col_index(c.get("r") or "") if c.get("r") else len(cells)
                    t = c.get("t", "n")
                    v = None
                    vnode = next((x for x in c if _local(x.tag) == "v"), None)
                    if t == "inlineStr":
                        v = "".join(x.text or "" for x in c.iter() if _local(x.tag) == "t")
                    elif vnode is not None and vnode.text is not None:
                        raw = vnode.text
                        if t == "s":
                            v = shared[int(raw)] if raw.isdigit() and int(raw) < len(shared) else ""
                        elif t == "b":
                            v = raw == "1"
                        elif t in ("str", "e"):
                            v = raw
                        else:
                            try:
                                num = float(raw)
                            except ValueError:
                                v = raw
                            else:
                                if int(c.get("s") or 0) in date_styles:
                                    v = _excel_date(num, date1904)
                                else:
                                    v = int(num) if num.is_integer() else num
                    while len(cells) < ci:
                        cells.append(None)
                    cells.append(v)
                rows.append(cells)
            out.append((sh.get("name") or "Sheet", rows))
    return out


class _TableParser(html.parser.HTMLParser):
    def __init__(self):
        html.parser.HTMLParser.__init__(self)
        self.tables, self._row, self._cell = [], None, None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.tables.append([])
        elif tag == "tr" and self.tables:
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []
        elif tag == "br" and self._cell is not None:
            self._cell.append("\n")

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._cell is not None:
            self._row.append(re.sub(r"[ \t\r\f\v]+", " ", "".join(self._cell)).strip())
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self.tables[-1].append(self._row)
            self._row = None

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)


def _read_html(path):
    with open(path, "rb") as f:
        raw = f.read(MAX_PART_BYTES)
    text = raw.decode("utf-8-sig", errors="replace")
    p = _TableParser()
    p.feed(text)
    return [("Table%d" % (i + 1), t) for i, t in enumerate(p.tables) if t]


def read_workbook(path):
    """[(sheet_name, rows)], rows = lists of str/int/float/bool/datetime/None."""
    with open(path, "rb") as f:
        head = f.read(512)
    if head[:4] == ZIP_MAGIC:
        return _read_xlsx(path)
    if head[:8] == OLE2_MAGIC:
        raise UnsupportedFormat("%s is a legacy binary .xls; the standard library "
                                "cannot read it - open it in Excel and save as .xlsx"
                                % os.path.basename(path))
    if b"<table" in head.lower() or b"<html" in head.lower() or head.lstrip().startswith(b"<"):
        return _read_html(path)
    raise UnsupportedFormat("%s is not an Excel workbook" % os.path.basename(path))


# ---------------------------------------------------------------- writing
_ILLEGAL = re.compile(u"[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")


def _colname(i):
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


def _cell_xml(ref, v, header=False):
    if v is None or v == "":
        return '<c r="%s"%s/>' % (ref, ' s="1"' if header else "")
    if isinstance(v, bool):
        return '<c r="%s" t="b"><v>%d</v></c>' % (ref, int(v))
    if isinstance(v, (int, float)) and not header:
        return '<c r="%s"><v>%r</v></c>' % (ref, v)
    if isinstance(v, _dt.datetime):
        serial = (v - _dt.datetime(1899, 12, 30)).total_seconds() / 86400.0
        style = 3 if (v.hour or v.minute or v.second) else 2
        return '<c r="%s" s="%d"><v>%r</v></c>' % (ref, style, serial)
    if isinstance(v, _dt.date):
        serial = (v - _dt.date(1899, 12, 30)).days
        return '<c r="%s" s="2"><v>%d</v></c>' % (ref, serial)
    s = _ILLEGAL.sub("", str(v))
    if len(s) > CELL_MAX:
        s = s[:CELL_MAX - 20] + " ...(truncated)"
    # inline strings are stored as text, never as formulas
    return '<c r="%s" t="inlineStr"%s><is><t xml:space="preserve">%s</t></is></c>' % (
        ref, ' s="1"' if header else "", _esc(s))


def _width(v):
    if isinstance(v, (_dt.date, _dt.datetime)):
        return 12
    s = str(v if v is not None else "")
    return max((len(x) for x in s.split("\n")), default=0)


_STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    '<numFmts count="2"><numFmt numFmtId="164" formatCode="dd\\-mmm\\-yyyy"/>'
    '<numFmt numFmtId="165" formatCode="dd\\-mmm\\-yyyy\\ hh:mm"/></numFmts>'
    '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts>'
    '<fills count="3"><fill><patternFill patternType="none"/></fill>'
    '<fill><patternFill patternType="gray125"/></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FF1F4E78"/></patternFill></fill></fills>'
    '<borders count="1"><border/></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="4"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
    '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
    '<xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
    '</cellXfs></styleSheet>')


def workbook_bytes(sheets):
    """sheets: [(name, header_list, rows)] -> .xlsx file content."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        ov = "".join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/'
                     'vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % (i + 1)
                     for i in range(len(sheets)))
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   + ov + '</Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                   '</Relationships>')
        sh = "".join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (_esc(n[:31]), i + 1, i + 1)
                     for i, (n, _h, _r) in enumerate(sheets))
        z.writestr("xl/workbook.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                   '<sheets>' + sh + '</sheets></workbook>')
        rl = "".join('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i + 1, i + 1)
                     for i in range(len(sheets)))
        rl += ('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
               % (len(sheets) + 1))
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   + rl + '</Relationships>')
        z.writestr("xl/styles.xml", _STYLES)
        for i, (name, header, rows) in enumerate(sheets):
            widths = [_width(h) for h in header]
            parts = []
            allrows = [header] + [list(r) for r in rows]
            for r_i, row in enumerate(allrows):
                cells = []
                for c_i, v in enumerate(row):
                    if c_i >= len(widths):
                        widths.append(0)
                    if r_i < 200:
                        widths[c_i] = max(widths[c_i], min(_width(v), 60))
                    cells.append(_cell_xml("%s%d" % (_colname(c_i), r_i + 1), v, header=(r_i == 0)))
                parts.append('<row r="%d">%s</row>' % (r_i + 1, "".join(cells)))
            cols = "".join('<col min="%d" max="%d" width="%.1f" customWidth="1"/>'
                           % (k + 1, k + 1, max(8, w + 2)) for k, w in enumerate(widths))
            last = "%s%d" % (_colname(max(len(header), 1) - 1), len(allrows))
            z.writestr("xl/worksheets/sheet%d.xml" % (i + 1),
                       '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                       '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                       '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" '
                       'activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
                       + ("<cols>%s</cols>" % cols if cols else "")
                       + "<sheetData>" + "".join(parts) + "</sheetData>"
                       + ('<autoFilter ref="A1:%s"/>' % last if header else "")
                       + "</worksheet>")
    return buf.getvalue()


def write_workbook(path, sheets):
    """sheets: [(name, header_list, rows)]. Atomic save. A file left open in
    Excel raises PermissionError with a plain message."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    data = workbook_bytes(sheets)
    tmp = path + ".part"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except PermissionError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise PermissionError("cannot write %s - is it open in Excel? Close it and run again."
                              % path)
    return path
