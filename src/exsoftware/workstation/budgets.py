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
    eager_candidates: int = 1024
    preview_instructions: int = 1800
    preview_functions: int = 3
    detail_bytes: int = 2 * 1024**2
    saved_details: int = 2048
    saved_detail_bytes: int = 256 * 1024**2
    page_size: int = 64
    active_reviews: int = 2


BUDGET = Budgets()
