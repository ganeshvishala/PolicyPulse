"""AlgoSec rule-name -> ticket normalization.

    Allow_CRQ000000008837_web   -> CRQ000000008837   (suffix "_web")
    crq8837-2                   -> CRQ000000008837   (suffix "-2")
    RFC253454567_1              -> RFC253454567      (suffix "_1")
    RFC2534545671               -> RFC2534545671     (the whole digit run;
                                                      never cut to 9 digits)

The full contiguous digit run after CRQ/RFC is the ticket number. Anything
after a separator (_ - . space) is a suffix and ignored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

TICKET_RE = re.compile(r"(?<![A-Z0-9])(CRQ|RFC)\s*0*?(\d+)(?!\d)", re.I)
_SUFFIX_RE = re.compile(r"[_\-.\s]([A-Za-z0-9]+)")
NO_TICKET = "NO_TICKET"

# strict SMAX RFC id: exactly 9 digits, with boundaries
_RFC9_PREFIXED = re.compile(r"(?<![A-Za-z0-9])RFC\s*(\d{9})(?!\d)", re.I)
_BARE9 = re.compile(r"(?<![A-Za-z0-9])(\d{9})(?!\d)")


@dataclass
class TicketRef:
    ticket: str
    prefix: str
    digits: str
    suffix: str
    start: int
    end: int


def _canon(prefix, digits, crq_pad, rfc_pad):
    prefix = prefix.upper()
    pad = crq_pad if prefix == "CRQ" else rfc_pad
    if pad:
        digits = (digits.lstrip("0") or "0").zfill(pad)
    return prefix + digits


def find_ticket_refs(text, crq_pad=12, rfc_pad=0) -> List[TicketRef]:
    """Every ticket reference in order (duplicates kept)."""
    if not text:
        return []
    text = str(text)
    out = []
    for m in TICKET_RE.finditer(text):
        suffix = ""
        sm = _SUFFIX_RE.match(text, m.end())
        if sm and not TICKET_RE.match(text, sm.start(1)):
            suffix = sm.group(0)
        out.append(TicketRef(_canon(m.group(1), m.group(2), crq_pad, rfc_pad),
                             m.group(1).upper(), m.group(2), suffix,
                             m.start(), m.end()))
    return out


def normalize_ticket_refs(text, crq_pad=12, rfc_pad=0) -> List[str]:
    """All tickets found, de-duplicated, in order of appearance."""
    seen, out = set(), []
    for r in find_ticket_refs(text, crq_pad, rfc_pad):
        if r.ticket not in seen:
            seen.add(r.ticket)
            out.append(r.ticket)
    return out


@dataclass
class RuleMatch:
    tickets: List[str]
    match_source: str                 # NAME | COMMENT | NONE
    suffixes: List[str] = field(default_factory=list)
    comment_extra: List[str] = field(default_factory=list)  # in comment, not in name


def match_rule(rule_name, comment=None, crq_pad=12, rfc_pad=0) -> RuleMatch:
    """Rule name first, then comment. Tickets that appear only in the
    comment of a NAME match are kept in comment_extra (never dropped)."""
    name_refs = find_ticket_refs(rule_name, crq_pad, rfc_pad)
    com = normalize_ticket_refs(comment, crq_pad, rfc_pad)
    if name_refs:
        tickets = normalize_ticket_refs(rule_name, crq_pad, rfc_pad)
        sfx = [r.suffix for r in name_refs if r.suffix]
        return RuleMatch(tickets, "NAME", sfx, [t for t in com if t not in tickets])
    if com:
        return RuleMatch(com, "COMMENT", [], [])
    return RuleMatch([], "NONE", [], [])


def portal_for(ticket) -> Optional[str]:
    t = (ticket or "").upper()
    if t.startswith("CRQ"):
        return "BMC"
    if t.startswith("RFC"):
        return "SMAX"
    return None


def is_valid_smax_rfc(ticket) -> bool:
    return bool(re.fullmatch(r"RFC\d{9}", ticket or ""))


def parse_rfc_ids(text) -> List[str]:
    """Strict 9-digit SMAX RFC ids from free text ("RFC253454567",
    "253454567"). Digits inside CRQ numbers, longer digit runs and
    RFC numbers with 10+ digits are never used. Returns bare 9-digit ids."""
    if not text:
        return []
    text = str(text)
    out = []
    for m in _RFC9_PREFIXED.finditer(text):
        if m.group(1) not in out:
            out.append(m.group(1))
    # blank out every CRQ/RFC reference, then look for bare 9-digit ids
    blank = TICKET_RE.sub(lambda m: " " * len(m.group(0)), text)
    for m in _BARE9.finditer(blank):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def parse_ticket_list(text, crq_pad=12, rfc_pad=0) -> List[str]:
    """Tickets from a --tickets file: CRQ/RFC references plus bare 9-digit
    numbers (treated as SMAX RFCs)."""
    out = normalize_ticket_refs(text, crq_pad, rfc_pad)
    blank = TICKET_RE.sub(lambda m: " " * len(m.group(0)), str(text or ""))
    for m in _BARE9.finditer(blank):
        t = "RFC" + m.group(1)
        if t not in out:
            out.append(t)
    return out
