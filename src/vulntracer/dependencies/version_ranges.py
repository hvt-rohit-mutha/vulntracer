"""Version ranges as each package manager writes them, such as "^1.2" or "~> 3.0"."""

import re
from collections.abc import Iterable
from functools import cmp_to_key

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion

from .versions import compare, is_pre_release

_Bound = tuple[str, str]
_OPERATOR = r"\^|~>|~|>=|<=|!=|==|>|<|="
_PART = re.compile(rf"({_OPERATOR})?\s*([vV]?(?:\d|[xX*](?!\w))[^\s,]*)(?:\s*,\s*|\s+|$)")
_NUGET = re.compile(r"([\[(])\s*([^,\[\]()]*?)\s*(?:(,)\s*([^,\[\]()]*?)\s*)?([\])])")


class BadRange(ValueError):
    """Not a range this module can read, such as a link to a git repository."""


def allows(requirement: str, version: str, ecosystem: str) -> bool:
    return bool(_matching([version], requirement, ecosystem))


def choose(versions: Iterable[str], requirement: str, ecosystem: str) -> str | None:
    """The version a fresh install would take: the newest allowed, or the oldest for NuGet."""
    found = _matching(versions, requirement, ecosystem)
    if not found:
        return None
    ordered = sorted(found, key=cmp_to_key(compare))
    return ordered[0] if ecosystem == "NuGet" else ordered[-1]


def _matching(versions: Iterable[str], requirement: str, ecosystem: str) -> list[str]:
    if ecosystem == "PyPI":
        return _python(versions, requirement)
    options = _parse(requirement.strip(), ecosystem)
    return [v for v in versions if any(_fits(v, bounds) for bounds in options)]


def _python(versions: Iterable[str], requirement: str) -> list[str]:
    try:
        wanted = SpecifierSet(requirement)
    except InvalidSpecifier as error:
        raise BadRange(requirement) from error
    found = []
    for version in versions:
        try:
            if wanted.contains(version, prereleases=bool(wanted.prereleases)):
                found.append(version)
        except InvalidVersion:
            continue
    return found


def _fits(version: str, bounds: list[_Bound]) -> bool:
    if is_pre_release(version):  # only wanted if the range names a preview of the same version
        core = _numbers(version)
        if not any(is_pre_release(b) and _numbers(b) == core for _, b in bounds):
            return False
    return all(_holds(compare(version, bound), operator) for operator, bound in bounds)


def _holds(order: int, operator: str) -> bool:
    match operator:
        case ">=":
            return order >= 0
        case ">":
            return order > 0
        case "<=":
            return order <= 0
        case "<":
            return order < 0
        case "!=":
            return order != 0
    return order == 0


def _parse(text: str, ecosystem: str) -> list[list[_Bound]]:
    """Alternatives, each a list of bounds that must all hold."""
    if ecosystem == "NuGet":
        return [_nuget(text)]
    if ecosystem == "npm" and text == "latest":
        return [[]]
    parts = re.split(r"\s*\|\|?\s*", text) if ecosystem in ("npm", "Packagist") else [text]
    return [_bounds(re.sub(r"@\w+$", "", part), ecosystem) for part in parts]


def _bounds(text: str, ecosystem: str) -> list[_Bound]:
    text = text.strip()
    if match := re.fullmatch(r"(\S+)\s+-\s+(\S+)", text):
        low, high = match.groups()
        return [*_expand(">=", low, ecosystem), *_expand("<=", high, "npm")]
    bounds: list[_Bound] = []
    position = 0
    while position < len(text):
        match = _PART.match(text, position)
        if not match:
            raise BadRange(text)
        bounds += _expand(match[1] or "", match[2], ecosystem)
        position = match.end()
    return bounds


def _numbers(version: str) -> list[int]:
    """The leading numbers: [1, 2] for "1.2.x" and "1.2-beta"."""
    numbers = []
    for part in re.split(r"[-+]", version.lstrip("vV"), maxsplit=1)[0].split("."):
        if not part.isdigit():
            break
        numbers.append(int(part))
    return numbers


def _after(numbers: list[int], index: int) -> str:
    """The first version after everything that starts with numbers[: index + 1]."""
    return ".".join(map(str, [*numbers[:index], numbers[index] + 1]))


def _expand(operator: str, version: str, ecosystem: str) -> list[_Bound]:
    """Write one part of a range, such as "^1.2", as plain bounds."""
    numbers = _numbers(version)
    wildcard = bool(re.search(r"(?:^|\.)[xX*]", version.lstrip("vV")))
    if not numbers:
        if wildcard:
            return []
        raise BadRange(version)
    start = ".".join(map(str, numbers)) if wildcard else version
    last = len(numbers) - 1
    partial = wildcard or (ecosystem == "npm" and len(numbers) < 3)

    if operator == "" and ecosystem == "crates.io" and not wildcard:
        operator = "^"
    if operator == "^":
        index = next((i for i, n in enumerate(numbers) if n), last)
        return [(">=", start), ("<", _after(numbers, index))]
    if operator in ("~", "~>"):
        if ecosystem in ("npm", "crates.io"):
            index = min(1, last)
        else:
            index = max(0, last - (not wildcard))
        return [(">=", start), ("<", _after(numbers, index))]
    if operator in ("", "=", "=="):
        return [(">=", start), ("<", _after(numbers, last))] if partial else [("=", start)]
    if partial and operator == ">":
        return [(">=", _after(numbers, last))]
    if partial and operator == "<=":
        return [("<", _after(numbers, last))]
    return [(operator, start)]


def _nuget(text: str) -> list[_Bound]:
    if not text:
        return []
    if match := _NUGET.fullmatch(text):
        opening, low, comma, high, closing = match.groups()
        if not comma:
            return [("=", low)]
        bounds = [(">=" if opening == "[" else ">", low)] if low else []
        return bounds + ([("<=" if closing == "]" else "<", high)] if high else [])
    numbers = _numbers(text)
    if not numbers:
        raise BadRange(text)
    return [(">=", ".".join(map(str, numbers)) if "*" in text else text)]
