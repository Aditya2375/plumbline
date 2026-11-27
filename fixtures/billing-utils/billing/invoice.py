from datetime import datetime, timezone

from .money import apply_tax


def line_total(qty: int, unit_cents: int) -> int:
    return qty * unit_cents


def invoice_total(lines, tax_rate_percent: str = "0") -> int:
    """Sum of qty * unit price for each (qty, unit_cents) line, plus tax."""
    subtotal = sum(line_total(q, c) for q, c in lines)
    return subtotal + apply_tax(subtotal, tax_rate_percent)


def format_due(deadline_utc_seconds: int) -> str:
    """The due date shown to customers. Deadlines are stored as UTC epoch seconds."""
    return datetime.fromtimestamp(deadline_utc_seconds, tz=timezone.utc).strftime("%Y-%m-%d")
