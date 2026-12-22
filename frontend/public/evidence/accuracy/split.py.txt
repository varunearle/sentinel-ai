"""Which variant of each family is used for tuning and which is kept for the final test.

Decided by a fixed seed before the first measurement, not by hand.
"""

import random

from .cases import CASES

SPLIT_SEED = 20261222


def halves() -> dict[str, list[str]]:
    rng = random.Random(SPLIT_SEED)
    tuning = {f"{family}-{rng.choice('ab')}" for family in sorted({c.family for c in CASES})}
    return {
        "tuning": [c.id for c in CASES if c.id in tuning],
        "final": [c.id for c in CASES if c.id not in tuning],
    }
