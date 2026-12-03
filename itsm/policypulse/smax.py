"""SMAX connector - ported from the working smax_fetch.py.

Kept from smax_fetch.py (source of truth):
  login   POST /auth/authentication-endpoint/authenticate/login?TENANTID=<t>
          JSON {"Login": user, "Password": pw} -> token text
  session token sent as cookie LWSSO_COOKIE_KEY=<token>
  files   GET /rest/<t>/ems/Change/<id>?layout=ChangeAttachments
          GET /rest/<t>/frs/file-list/<attachment id>
  RFC ids are 9 digits.
New:
  details GET /rest/<t>/ems/Change/<id>?layout=<configured fields>
          (same entity URL as the attachment call; VERIFY the related-person
           layout names RequestedByPerson.Name etc. on your tenant)
"""
from __future__ import annotations

import json
import re
import urllib.parse

from .connector_base import TicketConnector
from .transport import AuthError, HttpError


def _q(s):
    return urllib.parse.quote(str(s), safe="")


class SmaxConnector(TicketConnector):
    portal = "SMAX"

    def __init__(self, *a, **k):
        TicketConnector.__init__(self, *a, **k)
        self.base = self.cfg["base_url"].rstrip("/")
        self.tenant = str(self.cfg["tenant_id"])
        self._token = None

    def canonical(self, number):
        s = str(number or "").strip().upper()
        m = re.fullmatch(r"(?:RFC)?\s*(\d{9})", s)
        if not m:
            raise ValueError("not a 9-digit SMAX RFC id: %r" % number)
        return "RFC" + m.group(1)

    def _id(self, number):
        return self.canonical(number)[3:]

    def _headers(self, accept="application/json"):
        h = {"Cookie": "LWSSO_COOKIE_KEY=%s" % self._token}
        if accept:
            h["Accept"] = accept
        return h

    def login(self, username, password):
        url = "%s/auth/authentication-endpoint/authenticate/login?TENANTID=%s" % (
            self.base, _q(self.tenant))
        body = json.dumps({"Login": username, "Password": password}).encode("utf-8")
        try:
            r = self.t.request("POST", url, data=body, retry=False, headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/plain, */*"})
        except AuthError:
            self.audit.write(self.portal, "login", "", "AUTH_FAILED", "401/403",
                             "user=%s" % username)
            raise
        token = r.text().strip().strip('"')
        if r.status != 200 or not token or "<html" in token.lower() or len(token) > 8192:
            self.audit.write(self.portal, "login", "", "FAILED", r.status, "no valid token")
            raise AuthError("SMAX login did not return a valid token (HTTP %s). "
                            "Your SMAX may need SSO or an integration user." % r.status, r.status)
        self._token = token
        self.logged_in = True
        self.audit.write(self.portal, "login", "", "OK", r.status, "user=%s" % username)

    def logout(self):
        if not self.logged_in:
            return
        path = self.cfg.get("logout_path") or ""
        status, outcome = "", "LOCAL_ONLY"
        if path:
            try:
                url = self.base + "/" + path.lstrip("/")
                url = url.replace("{tenant}", _q(self.tenant))
                r = self.t.request("GET", url, headers=self._headers(None), retry=False)
                status, outcome = r.status, "OK"
            except HttpError as e:
                status, outcome = e.status or "", "FAILED"
        self._token = None
        self.logged_in = False
        self.t.jar.clear()
        self.audit.write(self.portal, "logout", "", outcome, status)

    def _entity(self, number, layout):
        self._require_login()
        url = "%s/rest/%s/ems/Change/%s?layout=%s" % (
            self.base, _q(self.tenant), _q(self._id(number)),
            urllib.parse.quote(layout, safe=",."))
        data = self.t.request("GET", url, headers=self._headers()).json()
        ents = data.get("entities") or []
        return ents[0] if ents else None

    def find_ticket(self, number):
        layout = list(self.cfg.get("layout") or []) + list(self.cfg.get("custom_fields") or [])
        for v in (self.cfg.get("fields") or {}).values():
            if v and v not in layout:
                layout.append(v)
        return self._flatten(self._entity(number, ",".join(layout)))

    @staticmethod
    def _flatten(ent):
        if not ent:
            return None
        rec = dict(ent.get("properties") or {})
        rel = ent.get("related_properties") or ent.get("relatedProperties") or {}
        for k, v in rel.items():
            rec[k] = v                                  # e.g. rec["OwnedByPerson"]["Email"]
            if isinstance(v, dict):
                for k2, v2 in v.items():
                    rec.setdefault("%s.%s" % (k, k2), v2)
        return rec

    def discover_record(self, number):
        """One record with every field (discover). Falls back to plain
        FULL_LAYOUT if the configured layout is refused (HTTP 400)."""
        layout = self.cfg.get("discover_layout") or "FULL_LAYOUT"
        try:
            return self._flatten(self._entity(number, layout))
        except HttpError as e:
            if e.status == 400 and layout != "FULL_LAYOUT":
                return self._flatten(self._entity(number, "FULL_LAYOUT"))
            raise

    def all_attachments(self, number):
        """Every attachment of the change (any type), for discover."""
        return self._attachment_items(number, excel_only=False)

    def list_attachments(self, number):
        return self._attachment_items(number, excel_only=True)

    def _attachment_items(self, number, excel_only):
        ent = self._entity(number, "ChangeAttachments")
        if not ent:
            return []
        raw = (ent.get("properties") or {}).get("ChangeAttachments")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                raw = None
        if isinstance(raw, dict):
            items = raw.get("complexTypeProperties") or raw.get("attachments") or []
        elif isinstance(raw, list):
            items = raw
        else:
            items = []
        out = []
        for item in items:
            props = item.get("properties") if isinstance(item, dict) and "properties" in item else item
            if not isinstance(props, dict) or not props.get("id"):
                continue
            fname = str(props.get("file_name") or "")
            ext = str(props.get("file_extension") or "").lstrip(".").lower()
            if not ext:
                ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
            if not excel_only or ext in ("xlsx", "xlsm", "xls"):
                out.append({"id": str(props["id"]), "file_name": fname, "ext": ext,
                            "size": props.get("size") or props.get("file_size") or ""})
        return out

    def _download_request(self, att, fileobj):
        if not re.fullmatch(r"[A-Za-z0-9\-_.]+", att["id"]):
            raise HttpError("unexpected attachment id")
        url = "%s/rest/%s/frs/file-list/%s" % (self.base, _q(self.tenant), _q(att["id"]))
        self.t.request("GET", url, headers=self._headers(None), stream_to=fileobj,
                       max_bytes=self.max_bytes, timeout=self.download_timeout)
