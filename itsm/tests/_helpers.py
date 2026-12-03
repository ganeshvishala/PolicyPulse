"""Test helpers. Builds .xlsx files by hand (shared strings + date styles),
independently of policypulse.xlsxio's writer, so the reader is tested
against Excel-like files and not only against itself."""
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
# tests always use the shipped placeholder config, never a local my_config.yaml
os.environ["POLICYPULSE_ITSM_CONFIG"] = os.path.join(ROOT, "config.yaml")


def excel_like_xlsx(path, sheets):
    """sheets: [(name, rows)]; a value ('DATE', serial) is written as a
    number with a dd/mm/yyyy custom date style; strings go to sharedStrings."""
    shared, idx = [], {}

    def sidx(s):
        if s not in idx:
            idx[s] = len(shared)
            shared.append(s)
        return idx[s]

    sheet_xml = []
    for name, rows in sheets:
        out = []
        for r, row in enumerate(rows, 1):
            cells = []
            for c, v in enumerate(row):
                ref = "%s%d" % (chr(65 + c), r)
                if v is None:
                    continue
                if isinstance(v, tuple) and v[0] == "DATE":
                    cells.append('<c r="%s" s="1"><v>%s</v></c>' % (ref, v[1]))
                elif isinstance(v, (int, float)):
                    cells.append('<c r="%s"><v>%s</v></c>' % (ref, v))
                else:
                    cells.append('<c r="%s" t="s"><v>%d</v></c>' % (ref, sidx(str(v))))
            out.append('<row r="%d">%s</row>' % (r, "".join(cells)))
        sheet_xml.append('<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/'
                         'spreadsheetml/2006/main"><sheetData>%s</sheetData></worksheet>' % "".join(out))
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.'
                   'openxmlformats.org/package/2006/content-types"></Types>')
        z.writestr("xl/workbook.xml", '<?xml version="1.0"?><workbook %s xmlns:r="http://schemas.'
                   'openxmlformats.org/officeDocument/2006/relationships"><sheets>%s</sheets></workbook>'
                   % (ns, "".join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (n, i + 1, i + 1)
                                  for i, (n, _r) in enumerate(sheets))))
        z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0"?><Relationships xmlns="http://'
                   'schemas.openxmlformats.org/package/2006/relationships">%s</Relationships>'
                   % "".join('<Relationship Id="rId%d" Target="worksheets/sheet%d.xml" Type="x"/>'
                             % (i + 1, i + 1) for i in range(len(sheets))))
        z.writestr("xl/sharedStrings.xml", '<?xml version="1.0"?><sst %s>%s</sst>' % (
            ns, "".join("<si><t>%s</t></si>" % s.replace("&", "&amp;").replace("<", "&lt;")
                        for s in shared)))
        z.writestr("xl/styles.xml", '<?xml version="1.0"?><styleSheet %s><numFmts count="1">'
                   '<numFmt numFmtId="170" formatCode="dd/mm/yyyy"/></numFmts><cellXfs count="2">'
                   '<xf numFmtId="0"/><xf numFmtId="170"/></cellXfs></styleSheet>' % ns)
        for i, x in enumerate(sheet_xml):
            z.writestr("xl/worksheets/sheet%d.xml" % (i + 1), x)
    return path
