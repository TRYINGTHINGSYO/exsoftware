"""Function Lab budgets. Core upload and child containment policies stay separate."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Budgets:
    input_bytes: int = 128 * 1024**2
    response_bytes: int = 8 * 1024**2
    candidates: int = 262_144
    unwind_records: int = 786_432
    symbols: int = 4096
    # Eager review and on-demand response limits are independent of index size.
    decoded_functions: int = 2048
    instructions: int = 16_384
    per_function: int = 2048
    page_size: int = 64
    active_reviews: int = 2


BUDGET = Budgets()
