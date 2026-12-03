import unittest

import _helpers  # noqa: F401
from policypulse.normalizer import (NO_TICKET, find_ticket_refs, match_rule,
                                    normalize_ticket_refs, parse_rfc_ids, parse_ticket_list)


class NormalizeTicketRefs(unittest.TestCase):
    def t(self, text, want):
        self.assertEqual(normalize_ticket_refs(text), want, text)

    def test_plain_crq(self):
        self.t("CRQ000000008837", ["CRQ000000008837"])

    def test_suffix_underscore_1(self):
        self.t("CRQ000000008837_1", ["CRQ000000008837"])

    def test_suffix_underscore_10(self):
        self.t("CRQ000000008837_10", ["CRQ000000008837"])

    def test_suffix_dash_2(self):
        self.t("CRQ000000008837-2", ["CRQ000000008837"])

    def test_suffix_letter(self):
        self.t("CRQ000000008837_A", ["CRQ000000008837"])

    def test_lowercase(self):
        self.t("crq000000008837_1", ["CRQ000000008837"])
        self.t("rfc253454567", ["RFC253454567"])

    def test_prefixed_text(self):
        self.t("Allow_CRQ000000008837_web", ["CRQ000000008837"])

    def test_crq_padding(self):
        self.t("CRQ8837", ["CRQ000000008837"])
        self.t("crq8837-2", ["CRQ000000008837"])

    def test_rfc_suffixes(self):
        self.t("RFC253454567_1", ["RFC253454567"])
        self.t("RFC253454567-3", ["RFC253454567"])

    def test_two_tickets_in_one_name(self):
        self.t("RFC253454567_RFC253454568", ["RFC253454567", "RFC253454568"])
        self.t("Allow_CRQ000000008837_and_RFC253454567_2", ["CRQ000000008837", "RFC253454567"])

    def test_dedup_keeps_order(self):
        self.t("RFC253454568 RFC253454567 rfc253454568_2", ["RFC253454568", "RFC253454567"])

    def test_ten_digit_rfc_is_not_truncated(self):
        self.t("RFC2534545671", ["RFC2534545671"])
        self.assertNotIn("RFC253454567", normalize_ticket_refs("RFC2534545671"))

    def test_empty_and_none(self):
        self.t("", [])
        self.t(None, [])

    def test_embedded_in_word_not_matched(self):
        self.t("XCRQ000000008837", [])
        self.t("9RFC253454567", [])

    def test_space_between_prefix_and_digits(self):
        self.t("RFC 253454567", ["RFC253454567"])

    def test_rfc_padding_configurable(self):
        self.assertEqual(normalize_ticket_refs("RFC4567", rfc_pad=9), ["RFC000004567"])
        self.assertEqual(normalize_ticket_refs("CRQ8837", crq_pad=0), ["CRQ8837"])

    def test_suffix_recorded(self):
        self.assertEqual([r.suffix for r in find_ticket_refs("Allow_RFC253454567_1")], ["_1"])
        self.assertEqual([r.suffix for r in find_ticket_refs("RFC253454567_RFC253454568")], ["", ""])


class MatchRule(unittest.TestCase):
    def test_name_first(self):
        m = match_rule("RFC253454567_1", "see CRQ8837")
        self.assertEqual((m.tickets, m.match_source), (["RFC253454567"], "NAME"))
        self.assertEqual(m.comment_extra, ["CRQ000000008837"])

    def test_comment_fallback(self):
        m = match_rule("Temp_rule", "approved under RFC 253454569")
        self.assertEqual((m.tickets, m.match_source), (["RFC253454569"], "COMMENT"))

    def test_none(self):
        m = match_rule("Cleanup", None)
        self.assertEqual((m.tickets, m.match_source), ([], "NONE"))
        self.assertEqual(NO_TICKET, "NO_TICKET")


class StrictRfcIds(unittest.TestCase):
    def test_prefixed_and_bare(self):
        self.assertEqual(parse_rfc_ids("RFC253454567, 253454568"), ["253454567", "253454568"])

    def test_never_from_crq(self):
        self.assertEqual(parse_rfc_ids("CRQ000253454567"), [])
        self.assertEqual(parse_rfc_ids("CRQ253454567"), [])
        self.assertEqual(parse_rfc_ids("CRQ 253454567"), [])

    def test_boundaries(self):
        self.assertEqual(parse_rfc_ids("2534545671"), [])
        self.assertEqual(parse_rfc_ids("RFC2534545671"), [])
        self.assertEqual(parse_rfc_ids("x253454567"), [])
        self.assertEqual(parse_rfc_ids("253454567_1"), ["253454567"])

    def test_ticket_list(self):
        self.assertEqual(parse_ticket_list("RFC253454567\nCRQ8837\n253454570\nCRQ000253454571"),
                         ["RFC253454567", "CRQ000000008837", "CRQ000253454571", "RFC253454570"])


if __name__ == "__main__":
    unittest.main()
