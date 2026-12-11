"""Common defensive decoding before the three protocol-specific validators."""
import json
import math


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate worker JSON key")
    return result


def decode(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    stack = [(value, 0)]
    remaining = 400_000
    while stack:
        item, depth = stack.pop()
        remaining -= 1
        if depth > 48 or remaining < 0:
            raise ValueError("worker JSON exceeds complexity budget")
        if isinstance(item, dict):
            for key in item:
                key.encode("utf-8")
            item = list(item.values())
        if isinstance(item, list):
            if len(item) > remaining - len(stack):
                raise ValueError("worker JSON exceeds node budget")
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            item.encode("utf-8")
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError("non-finite worker number")
    return value
