"""output/cache.json: ticket details, refreshed when older than N hours.
Contains owner e-mails (PII) - local disk only, never committed.
A failed refresh never replaces a good cached entry."""
from __future__ import annotations

import datetime as _dt
import json
import os

from .metadata import TicketDetails, details_from_dict, details_to_dict

VERSION = 1


def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)


class DetailsCache(object):
    def __init__(self, path, max_age_hours=24):
        self.path = path
        self.max_age = _dt.timedelta(hours=max_age_hours)
        self.entries = {}
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if data.get("version") == VERSION:
                    self.entries = data.get("tickets") or {}
            except (ValueError, OSError):
                self.entries = {}          # corrupt cache: start fresh, keep the file until save

    def get(self, ticket):
        e = self.entries.get(ticket)
        return details_from_dict(e["details"]) if e else None

    def age(self, ticket):
        e = self.entries.get(ticket)
        if not e:
            return None
        try:
            return _now() - _dt.datetime.strptime(e["cached_at"], "%Y-%m-%dT%H:%M:%SZ")
        except (KeyError, ValueError):
            return None

    def is_fresh(self, ticket):
        a = self.age(ticket)
        return a is not None and a <= self.max_age

    def put(self, d: TicketDetails):
        self.entries[d.ticket] = {"cached_at": _now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                                  "details": details_to_dict(d)}

    def save(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        tmp = self.path + ".part"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"version": VERSION, "tickets": self.entries}, f,
                      ensure_ascii=False, indent=1, default=str)
        os.replace(tmp, self.path)
