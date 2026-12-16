"""Compare version numbers from any ecosystem.

Each ecosystem has its own ordering rules. This is one lenient ordering that agrees with all of
them for ordinary releases and pre-releases, which is what upgrade advice needs.
"""

import re
from functools import lru_cache

_TOKEN = re.compile(r"\d+|[a-z]+")
_PRE_RELEASE = {
    "dev": 0, "snapshot": 0, "canary": 0, "nightly": 0,
    "a": 1, "alpha": 1,
    "b": 2, "beta": 2,
    "m": 3, "milestone": 3, "pre": 3, "preview": 3, "next": 3,
    "c": 4, "cr": 4, "rc": 4,
}  # fmt: skip
_POST_RELEASE = {"post", "sp", "patch"}

_Token = tuple[int, int]
_ZERO: _Token = (0, 0)


@lru_cache(maxsize=200_000)
def _tokens(version: str) -> tuple[_Token, ...]:
    text = version.strip().lower().split("+", 1)[0]
    text = re.sub(r"^v(?=\d)", "", text)
    tokens: list[_Token] = []
    for part in _TOKEN.findall(text):
        if part.isdigit():
            tokens.append((0, int(part)))
        elif part in _PRE_RELEASE:
            tokens.append((-1, _PRE_RELEASE[part]))
        elif part in _POST_RELEASE:
            tokens.append((1, 0))
        # Other words ("release", "final", "jre") do not change the order.
    return tuple(tokens)


def compare(a: str, b: str) -> int:
    """Negative if a is older than b, positive if newer, zero if they are the same version."""
    left, right = _tokens(a), _tokens(b)
    size = max(len(left), len(right))
    left += (_ZERO,) * (size - len(left))
    right += (_ZERO,) * (size - len(right))
    return (left > right) - (left < right)


def is_newer(version: str, *, than: str) -> bool:
    return compare(version, than) > 0


def is_pre_release(version: str) -> bool:
    return any(kind == -1 for kind, _ in _tokens(version))


def change_size(current: str, latest: str) -> str:
    a, b = ((v.lstrip("v").split(".") + ["0", "0"])[:2] for v in (current, latest))
    if a[0] != b[0]:
        return "major"
    return "minor" if a[1] != b[1] else "patch"
