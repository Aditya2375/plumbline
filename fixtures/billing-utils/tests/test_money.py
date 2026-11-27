import unittest

from billing.money import apply_tax, cents_to_str


class MoneyTests(unittest.TestCase):
    def test_format(self):
        self.assertEqual(cents_to_str(1234), "12.34")
        self.assertEqual(cents_to_str(-5), "-0.05")

    def test_tax_rounds_half_up(self):
        self.assertEqual(apply_tax(1050, "10"), 105)
        self.assertEqual(apply_tax(25, "10"), 3)  # 2.5 rounds up to 3
