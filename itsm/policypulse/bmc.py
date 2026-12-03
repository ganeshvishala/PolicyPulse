"""BMC Helix (AR System REST API) connector. Read-only.

  login   POST /api/jwt/login  (form: username, password) -> JWT text
  auth    header  Authorization: AR-JWT <token>
  logout  POST /api/jwt/logout
  details GET /api/arsys/v1/entry/CHG:Infrastructure Change
              ?q='Infrastructure Change ID'="<CRQ>"&fields=values(<list>)
  files   work-info entries of the change (form CHG:WorkLog by default) and
          their attachment fields z2AF Work Log01..03       # VERIFY all
          GET /api/arsys/v1/entry/<form>/<entry id>/attach/<field>
Field names come from config.yaml (bmc.fields); every one is VERIFY.
"""
from __future__ import annotations

import re
import urllib.parse

from .connector_base import TicketConnector
from .normalizer import TICKET_RE
from .transport import AuthError, HttpError


def _q(s):
    return urllib.parse.quote(str(s), safe="")


class BmcConnector(TicketConnector):
    portal = "BMC"

    def __init__(self, *a, crq_pad=12, **k):
        TicketConnector.__init__(self, *a, **k)
        self.base = self.cfg["base_url"].rstrip("/")
        self.crq_pad = crq_pad
        self._token = None

    def canonical(self, number):
        s = str(number or "").strip()
        m = TICKET_RE.fullmatch(s)
        if not m or m.group(1).upper() != "CRQ":
            raise ValueError("not a CRQ number: %r" % number)
        digits = (m.group(2).lstrip("0") or "0").zfill(self.crq_pad)
        return "CRQ" + digits

    def _headers(self, accept="application/json"):
        h = {"Authorization": "AR-JWT %s" % self._token}
        if accept:
            h["Accept"] = accept
        return h

    def login(self, username, password):
        body = urllib.parse.urlencode({"username": username, "password": password}).encode()
        try:
            r = self.t.request("POST", self.base + "/api/jwt/login", data=body, retry=False,
                               headers={"Content-Type": "application/x-www-form-urlencoded"})
        except AuthError:
            self.audit.write(self.portal, "login", "", "AUTH_FAILED", "401/403",
                             "user=%s" % username)
            raise
        token = r.text().strip()
        if r.status != 200 or not token or "<html" in token.lower() or len(token) > 16384:
            self.audit.write(self.portal, "login", "", "FAILED", r.status, "no valid token")
            raise AuthError("BMC login did not return a token (HTTP %s)" % r.status, r.status)
        self._token = token
        self.logged_in = True
        self.audit.write(self.portal, "login", "", "OK", r.status, "user=%s" % username)

    def logout(self):
        if not self.logged_in:
            return
        status, outcome = "", "OK"
        try:
            r = self.t.request("POST", self.base + "/api/jwt/logout", data=b"",
                               headers=self._headers(None), retry=False)
            status = r.status
        except HttpError as e:
            status, outcome = e.status or "", "FAILED"
        self._token = None
        self.logged_in = False
        self.t.jar.clear()
        self.audit.write(self.portal, "logout", "", outcome, status)

    def _query(self, form, id_field, value, field_list):
        self._require_login()
        q = "'%s'=\"%s\"" % (id_field, value)
        url = "%s/api/arsys/v1/entry/%s?q=%s" % (self.base, _q(form), _q(q))
        if field_list:
            url += "&fields=" + _q("values(%s)" % ",".join(field_list))
        return self.t.request("GET", url, headers=self._headers()).json().get("entries") or []

    def find_ticket(self, number):
        ticket = self.canonical(number)
        fm = self.cfg.get("fields") or {}
        flds = [self.cfg["id_field"]] + [v for v in fm.values() if v]
        flds = list(dict.fromkeys(flds))
        entries = self._query(self.cfg["change_form"], self.cfg["id_field"], ticket, flds)
        if not entries:
            return None
        return dict(entries[0].get("values") or {})

    def discover_record(self, number):
        """The change entry with every field (no field filter), for discover."""
        ticket = self.canonical(number)
        entries = self._query(self.cfg["change_form"], self.cfg["id_field"], ticket, [])
        return dict(entries[0].get("values") or {}) if entries else None

    def worklog_entries(self, number):
        """Every work-info entry of the change with its attachment fields
        (any field whose value looks like an attachment), for discover."""
        ticket = self.canonical(number)
        out = []
        for e in self._query(self.cfg["worklog_form"], self.cfg["worklog_id_field"], ticket, []):
            vals = e.get("values") or {}
            atts = [(k, str(v.get("name")), v.get("sizeBytes", "")) for k, v in sorted(vals.items())
                    if isinstance(v, dict) and v.get("name")]
            out.append({"entry_id": vals.get(self.cfg["worklog_entry_id_field"], ""),
                        "fields": sorted(vals), "attachments": atts})
        return out

    def list_attachments(self, number):
        ticket = self.canonical(number)
        form = self.cfg["worklog_form"]
        afields = list(self.cfg.get("attachment_fields") or [])
        eid_field = self.cfg["worklog_entry_id_field"]
        entries = self._query(form, self.cfg["worklog_id_field"], ticket, [eid_field] + afields)
        out = []
        for e in entries:
            vals = e.get("values") or {}
            links = e.get("_links") or {}
            eid = vals.get(eid_field)
            for f in afields:
                a = vals.get(f)
                if not isinstance(a, dict) or not a.get("name"):
                    continue
                name = str(a["name"])
                ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
                if ext not in ("xlsx", "xlsm", "xls"):
                    continue
                href = ""
                lk = links.get(f)
                if isinstance(lk, list) and lk and isinstance(lk[0], dict):
                    href = lk[0].get("href") or ""
                out.append({"id": "%s/%s" % (eid, f), "entry_id": eid, "field": f,
                            "form": form, "file_name": name, "ext": ext, "href": href})
        return out

    def _download_request(self, att, fileobj):
        if att.get("entry_id") is None or not re.fullmatch(r"[A-Za-z0-9_\-]+", str(att["entry_id"])):
            raise HttpError("unexpected work-info entry id")
        url = "%s/api/arsys/v1/entry/%s/%s/attach/%s" % (
            self.base, _q(att["form"]), _q(att["entry_id"]), _q(att["field"]))
        self.t.request("GET", url, headers=self._headers(None), stream_to=fileobj,
                       max_bytes=self.max_bytes, timeout=self.download_timeout)
