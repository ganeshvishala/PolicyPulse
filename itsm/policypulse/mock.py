"""MOCK mode: a simulated SMAX + BMC behind the real connectors.

Everything here is SIMULATED - invented tickets, people and dates. It
exercises the real connector, transport, download and report code paths
without any network. Reports made in mock mode are labelled SIMULATED.
"""
from __future__ import annotations

import io
import json
import re
import urllib.error
import urllib.parse

from .xlsxio import workbook_bytes

SIM_TOKEN = "SIMULATED-SESSION"


def _sheet(header, rows):
    return workbook_bytes([("Firewall Rules", header, rows)])


def default_fixtures():
    import datetime as dt
    D = dt.datetime
    port_hdr = ["S.No", "Source IP", "Destination IP", "Port", "Validity"]
    return {
        "smax": {
            "253454567": {
                "properties": {"Id": "253454567", "DisplayLabel": "SIMULATED: open 443 to app",
                               "Description": "Access for app rollout", "Status": "RequestStatusComplete",
                               "PhaseId": "Close", "ScheduledStartTime": 1764547200000,
                               "ScheduledEndTime": 1764633600000, "CreateTime": 1764460800000,
                               "RuleType_c": "Temporary", "AccessValidTill_c": 1794700800000,
                               "Comments_c": "call 9876543210 about 10.20.30.40"},
                "related_properties": {
                    "OwnedByPerson": {"Name": "Sim Owner One", "Email": "owner.one@example.com"},
                    "RequestedByPerson": {"Name": "Sim Requester", "Email": "req@example.com"}},
                "attachments": [("att-1", "RFC253454567 port sheet.xlsx",
                                 _sheet(port_hdr, [[1, "10.0.0.1", "10.1.0.1", "tcp/443", "31-10-2026"],
                                                   [2, "10.0.0.2", "10.1.0.1", "tcp/443", "15-11-2026"]]))],
            },
            "253454568": {
                "properties": {"Id": "253454568", "DisplayLabel": "SIMULATED: permanent DB access",
                               "Description": "Permanent access for reporting", "Status": "RequestStatusComplete"},
                "related_properties": {"OwnedByPerson": {"Name": "Sim Owner Two", "Email": "owner.two@example.com"}},
                "attachments": [],
            },
            "253454569": {
                "properties": {"Id": "253454569", "DisplayLabel": "SIMULATED: monitoring",
                               "Description": "Monitoring agent ports", "Status": "RequestStatusInProgress"},
                "related_properties": {},
                "attachments": [
                    ("att-2", "part1.xlsx", _sheet(["Source", "Destination", "Port"], [["a", "b", "22"]])),
                    ("att-3", "part2.xlsx", _sheet(["Source", "Destination", "Port"], [["c", "d", "53"]]))],
            },
        },
        "bmc": {
            "CRQ000000008837": {
                "values": {"Infrastructure Change ID": "CRQ000000008837",
                           "Description": "SIMULATED: vendor VPN access",
                           "Detailed Description": "Vendor access",
                           "Change Request Status": "Completed",
                           "Scheduled Start Date": "2026-10-01T10:00:00.000+0000",
                           "Scheduled End Date": "2026-10-01T12:00:00.000+0000",
                           "Submit Date": "2026-09-25T08:00:00.000+0000",
                           "Customer Full Name": "Sim Customer", "Customer Email": "cust@example.com",
                           "Requested By Full Name": "Sim Requester", "ASGRP": "SIM-NETWORK",
                           "Phone Number": "+91 22 6759 2000"},
                "attachments": [("000000000000101", "z2AF Work Log01", "CRQ8837 rules.xlsx",
                                 _sheet(["Rule", "Expiry Date"], [["r1", D(2026, 12, 20)]]))],
            },
            "CRQ000000008838": {
                "values": {"Infrastructure Change ID": "CRQ000000008838",
                           "Description": "SIMULATED: temporary partner access",
                           "Detailed Description": "Temporary access valid till 15-01-2027 for testing",
                           "Change Request Status": "Completed"},
                "attachments": [],
            },
        },
    }


class _Resp(object):
    def __init__(self, status, body, headers=None):
        self.status = status
        self.headers = headers or {}
        self._b = io.BytesIO(body)

    def read(self, n=-1):
        return self._b.read(n)

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class MockOpener(object):
    """Stands in for urllib's opener. `calls` records (method, url)."""

    def __init__(self, fixtures=None, fail=None):
        self.fx = fixtures or default_fixtures()
        self.calls = []
        self.fail = fail or {}       # substring of URL -> HTTP status to return

    def _err(self, url, code):
        raise urllib.error.HTTPError(url, code, "simulated", {}, io.BytesIO(b""))

    def open(self, req, timeout=None):
        url, method = req.full_url, req.get_method()
        self.calls.append((method, url))
        for frag, code in self.fail.items():
            if frag in url:
                self._err(url, code)
        u = urllib.parse.urlsplit(url)
        path = urllib.parse.unquote(u.path)
        qs = urllib.parse.parse_qs(u.query)
        hdr = {k.lower(): v for k, v in req.header_items()}
        if path.endswith("/authenticate/login") and method == "POST":
            body = json.loads(req.data.decode())
            if not body.get("Login") or not body.get("Password"):
                self._err(url, 401)
            return _Resp(200, SIM_TOKEN.encode())
        if path == "/api/jwt/login" and method == "POST":
            f = urllib.parse.parse_qs(req.data.decode())
            if not f.get("username") or not f.get("password"):
                self._err(url, 401)
            return _Resp(200, SIM_TOKEN.encode())
        if path.startswith("/rest/"):
            if SIM_TOKEN not in hdr.get("cookie", ""):
                self._err(url, 401)
            m = re.match(r"^/rest/[^/]+/ems/Change/(\d+)$", path)
            if m:
                rec = self.fx["smax"].get(m.group(1))
                if not rec:
                    return _Resp(200, json.dumps({"entities": []}).encode())
                layout = (qs.get("layout") or [""])[0]
                if layout == "ChangeAttachments":
                    items = [{"id": a[0], "file_name": a[1],
                              "file_extension": a[1].rsplit(".", 1)[-1]} for a in rec["attachments"]]
                    props = {"ChangeAttachments": json.dumps({"complexTypeProperties":
                                                              [{"properties": i} for i in items]})}
                    return _Resp(200, json.dumps({"entities": [{"properties": props}]}).encode())
                return _Resp(200, json.dumps({"entities": [{
                    "entity_type": "Change", "properties": rec["properties"],
                    "related_properties": rec.get("related_properties", {})}]}).encode())
            m = re.match(r"^/rest/[^/]+/frs/file-list/(.+)$", path)
            if m:
                for rec in self.fx["smax"].values():
                    for a in rec["attachments"]:
                        if a[0] == m.group(1):
                            return _Resp(200, a[2])
                self._err(url, 404)
        if path == "/api/jwt/logout":
            return _Resp(204, b"")
        if path.startswith("/api/arsys/v1/entry/"):
            if hdr.get("authorization") != "AR-JWT " + SIM_TOKEN:
                self._err(url, 401)
            m = re.match(r"^/api/arsys/v1/entry/([^/]+)/([^/]+)/attach/(.+)$", path)
            if m:
                for rec in self.fx["bmc"].values():
                    for a in rec["attachments"]:
                        if a[0] == m.group(2) and a[1] == m.group(3):
                            return _Resp(200, a[3])
                self._err(url, 404)
            form = path[len("/api/arsys/v1/entry/"):]
            q = (qs.get("q") or [""])[0]
            mm = re.search(r'="([^"]+)"', q)
            rec = self.fx["bmc"].get(mm.group(1)) if mm else None
            if not rec:
                return _Resp(200, json.dumps({"entries": []}).encode())
            if form == "CHG:WorkLog":
                entries = [{"values": {"Request ID": a[0], a[1]: {"name": a[2], "sizeBytes": len(a[3])}},
                            "_links": {a[1]: [{"href": "simulated"}]}} for a in rec["attachments"]]
                return _Resp(200, json.dumps({"entries": entries}).encode())
            return _Resp(200, json.dumps({"entries": [{"values": rec["values"]}]}).encode())
        self._err(url, 404)
