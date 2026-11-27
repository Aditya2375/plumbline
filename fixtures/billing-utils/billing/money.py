from decimal import ROUND_HALF_UP, Decimal


def cents_to_str(cents: int) -> str:
    """Format an amount in cents as 12.34, with a minus sign for negatives."""
    sign = "-" if cents < 0 else ""
    cents = abs(cents)
    return f"{sign}{cents // 100}.{cents % 100:02d}"


def apply_tax(cents: int, rate_percent: str) -> int:
    """Tax in cents for an amount, rounding half up. `rate_percent` is a string such as "7.5"."""
    tax = Decimal(cents) * Decimal(rate_percent) / Decimal(100)
    return int(tax.quantize(Decimal(1), rounding=ROUND_HALF_UP))
