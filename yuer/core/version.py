"""Version comparison and dependency expression parsing (minimal 0.2.0
implementation).

Dependency expressions look like ``glibc``, ``glibc>=2.44``, ``libnl==3.12.0``.
0.2.0 supports only these operators; full rpmvercmp alignment lands in 0.3.0
(see t0004 section 2.3).

Comparison rules (a simplified rpmvercmp — sufficient and deterministic):

1. Split into segments on non-alphanumeric characters (``.``/``-``/``_``/``+`` etc.);
2. Compare segment by segment: both numeric -> compare as numbers; both alpha
   -> compare lexicographically; a numeric segment beats an alpha segment
   (``1.0.1`` > ``1.0.rc1``);
3. On a common prefix, more segments wins (``1.0.1`` > ``1.0``, ``1.0a`` > ``1.0``).

Note: no epoch (``1:2.0``) and no ``~`` prerelease semantics; those come with
0.3.0.
"""

from __future__ import annotations

import re

OPS = (">=", "<=", "==", "!=", ">", "<")
_SEGMENT = re.compile(r"[0-9]+|[A-Za-z]+")


def parse(spec: str) -> tuple[str, str, str]:
    """Split into ``(name, op, version)``; without an operator ``op`` and
    ``version`` are empty strings."""
    text = str(spec).strip()
    for op in OPS:
        index = text.find(op)
        if index > 0:
            name = text[:index].strip()
            want = text[index + len(op):].strip()
            if name and want:
                return name, op, want
    return text, "", ""


def _segments(text: str) -> list[str]:
    return _SEGMENT.findall(text)


def compare(left: str, right: str) -> int:
    """Return -1 / 0 / 1."""
    if left == right:
        return 0
    a, b = _segments(left), _segments(right)
    for x, y in zip(a, b):
        if x == y:
            continue
        x_num, y_num = x.isdigit(), y.isdigit()
        if x_num and y_num:
            xi, yi = int(x), int(y)
            if xi != yi:
                return 1 if xi > yi else -1
            continue
        if x_num != y_num:
            return 1 if x_num else -1
        return 1 if x > y else -1
    if len(a) == len(b):
        return 0
    return 1 if len(a) > len(b) else -1


def satisfies(current: str, op: str, want: str) -> bool:
    """Whether ``current`` satisfies ``op want``; always true without an
    operator."""
    if not op:
        return True
    result = compare(str(current), str(want))
    if op == ">=":
        return result >= 0
    if op == "<=":
        return result <= 0
    if op == "==":
        return result == 0
    if op == "!=":
        return result != 0
    if op == ">":
        return result > 0
    if op == "<":
        return result < 0
    raise ValueError(f"unknown operator: {op!r}")
