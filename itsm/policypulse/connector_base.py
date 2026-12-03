"""TicketConnector: the interface both portals implement.

    login(username, password) / logout()
    find_ticket(number)        -> raw record dict or None
    list_attachments(number)   -> [{"id", "file_name", "ext", ...}]
    download(att, dest_path)   -> saved path (.part, magic-byte check, rename)
    get_details(number, sheets_dir=None) -> TicketDetails
    fetch_sheets(number, out_dir) -> [saved paths]

File naming is the same for both portals:
    one Excel attachment  -> <TICKET>.xlsx   (.xlsm / .xls by content)
    several               -> <TICKET>_1.xlsx, <TICKET>_2.xlsx ...
Existing files are never overwritten.
"""
from __future__ import annotations

import os
from typing import List, Optional

from . import expiry as X
from .metadata import TicketDetails, build_details, get_path
from .security import NullAudit
from .transport import AuthError, HttpError
from .xlsxio import detect_excel_kind

EXCEL_EXTS = ("xlsx", "xlsm", "xls")


class TicketNotFound(LookupError):
    pass


def attachment_names(ticket, kinds):
    """kinds: detected extension per attachment, in order."""
    if len(kinds) == 1:
        return ["%s.%s" % (ticket, kinds[0])]
    return ["%s_%d.%s" % (ticket, i + 1, k) for i, k in enumerate(kinds)]


def existing_sheets(ticket, out_dir):
    return X.sheet_paths(ticket, out_dir)


class TicketConnector(object):
    portal = ""

    def __init__(self, cfg, transport, audit=None, mode="LIVE", max_bytes=50 * 1024 * 1024,
                 download_timeout=120):
        self.cfg = cfg
        self.t = transport
        self.audit = audit or NullAudit()
        self.mode = mode
        self.max_bytes = max_bytes
        self.download_timeout = download_timeout
        self.logged_in = False

    # ---- to implement per portal
    def canonical(self, number) -> str:
        raise NotImplementedError

    def login(self, username, password):
        raise NotImplementedError

    def logout(self):
        raise NotImplementedError

    def find_ticket(self, number) -> Optional[dict]:
        raise NotImplementedError

    def list_attachments(self, number) -> List[dict]:
        raise NotImplementedError

    def _download_request(self, att, fileobj):
        raise NotImplementedError

    # ---- shared
    def _require_login(self):
        if not self.logged_in:
            raise AuthError("not logged in")

    def download(self, att, dest_path):
        """Download to dest_path.part, check magic bytes, rename to the
        extension the bytes prove (.xlsx/.xlsm/.xls). Returns final path."""
        self._require_login()
        part = dest_path + ".part"
        try:
            with open(part, "wb") as f:
                self._download_request(att, f)
            kind = detect_excel_kind(part)
            if kind is None:
                raise HttpError("downloaded file is not an Excel workbook "
                                "(could be an error or login page)")
            final = os.path.splitext(dest_path)[0] + "." + kind
            if os.path.exists(final):
                raise HttpError("%s already exists" % os.path.basename(final))
            os.replace(part, final)
            return final
        finally:
            if os.path.exists(part):
                try:
                    os.remove(part)
                except OSError:
                    pass

    def fetch_sheets(self, number, out_dir, skip_existing=True) -> List[str]:
        ticket = self.canonical(number)
        os.makedirs(out_dir, exist_ok=True)
        have = existing_sheets(ticket, out_dir)
        if have and skip_existing:
            self.audit.write(self.portal, "download", ticket, "SKIPPED", "",
                             "already present: %d file(s)" % len(have))
            return have
        atts = [a for a in self.list_attachments(ticket) if a.get("ext") in EXCEL_EXTS]
        if not atts:
            self.audit.write(self.portal, "download", ticket, "NO_ATTACHMENT")
            return []
        # name by claimed type first; download() fixes the extension by content
        names = attachment_names(ticket, [a["ext"] for a in atts])
        saved = []
        for att, name in zip(atts, names):
            dest = os.path.join(out_dir, name)
            stem = os.path.splitext(dest)[0]
            if any(os.path.exists(stem + "." + e) for e in EXCEL_EXTS):
                self.audit.write(self.portal, "download", ticket, "SKIPPED", "", name + " exists")
                continue
            try:
                p = self.download(att, dest)
            except AuthError:
                self.audit.write(self.portal, "download", ticket, "AUTH_FAILED", "401/403")
                raise
            except (HttpError, OSError) as e:
                self.audit.write(self.portal, "download", ticket, "FAILED",
                                 getattr(e, "status", "") or "", str(e))
                continue
            saved.append(p)
            self.audit.write(self.portal, "download", ticket, "OK", "", os.path.basename(p))
        return saved

    def get_details(self, number, sheets_dir=None) -> TicketDetails:
        ticket = self.canonical(number)
        rec = self.find_ticket(ticket)
        if rec is None:
            self.audit.write(self.portal, "get_details", ticket, "NOT_FOUND")
            return TicketDetails(ticket=ticket, portal=self.portal, found=False, mode=self.mode)
        fm = self.cfg.get("fields", {})
        d = build_details(ticket, self.portal, rec, fm, mode=self.mode)
        apply_expiry(d, sheets_dir, fm)
        self.audit.write(self.portal, "get_details", ticket, "OK", "",
                         "expiry=%s/%s" % (d.expiry_type, d.expiry_source))
        return d


def apply_expiry(d: TicketDetails, sheets_dir, fieldmap):
    e = X.resolve_expiry(
        type_value=get_path(d.raw, fieldmap.get("expiry_type", "")),
        date_value=get_path(d.raw, fieldmap.get("expiry_date", "")),
        sheet_files=X.sheet_paths(d.ticket, sheets_dir),
        title=d.title, description=d.description)
    d.expiry_type, d.expiry_date, d.expiry_source = e.expiry_type, e.expiry_date, e.expiry_source
    d.expiry_note = e.note
    return d
