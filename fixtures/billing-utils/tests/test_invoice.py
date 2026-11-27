import unittest

from billing.invoice import format_due, invoice_total, line_total


class InvoiceTests(unittest.TestCase):
    def test_line_total(self):
        self.assertEqual(line_total(3, 250), 750)

    def test_invoice_total_with_tax(self):
        self.assertEqual(invoice_total([(2, 500), (1, 250)], "10"), 1375)

    def test_invoice_total_no_tax(self):
        self.assertEqual(invoice_total([(1, 999)]), 999)

    def test_format_due_is_the_utc_date(self):
        # 2026-11-30 20:00:00 UTC
        self.assertEqual(format_due(1796068800), "2026-11-30")
