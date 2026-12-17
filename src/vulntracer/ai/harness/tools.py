"""The tools the built-in agent can use. They only read, and only inside the project.

Secret files (such as .env and private keys), binary files, very large files and Vulntracer's
own reports are never shown. Nothing is run.
"""

from pathlib import Path
from typing import Any

from ...lookups.end_of_life import INSTALLED_FOLDERS, walk_files
from ..connectors.base import Tool
from ..evidence import _PACKAGE_FILES, _is_own_report, is_secret_file
from ..instructions import tool_text as text

_MAX_BYTES = 2_000_000
_MAX_LINES = 400
_MAX_LINE_CHARS = 400
_MAX_MATCHES = 60
_MAX_ENTRIES = 300


class ToolError(Exception):
    """The request could not be done. The message is sent back to the model."""


def _schema(properties: dict[str, Any]) -> dict[str, Any]:
    """Every field is required and nothing else is allowed, as strict tool schemas want."""
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


_EVIDENCE_ITEM = _schema(
    {"file": {"type": "string"}, "line": {"type": "integer"}, "snippet": {"type": "string"}}
)

TOOLS = [
    Tool(
        "search_code",
        text.SEARCH_CODE,
        _schema({"text": {"type": "string", "description": "The exact text to find."}}),
    ),
    Tool(
        "read_file",
        text.READ_FILE,
        _schema(
            {
                "path": {"type": "string", "description": "Path relative to the project."},
                "start": {"type": "integer", "description": "First line to show, from 1."},
                "line_count": {
                    "type": "integer",
                    "description": f"How many lines to show, at most {_MAX_LINES}.",
                },
            }
        ),
    ),
    Tool(
        "list_files",
        text.LIST_FILES,
        _schema(
            {"folder": {"type": "string", "description": "Path relative to the project, or ."}}
        ),
    ),
    Tool(
        "record_analysis",
        text.RECORD_ANALYSIS,
        _schema(
            {
                "verdict": {
                    "type": "string",
                    "enum": ["likely_reachable", "likely_unreachable", "unsure"],
                    "description": text.VERDICT,
                },
                "explanation": {"type": "string", "description": text.EXPLANATION},
                "evidence": {
                    "type": "array",
                    "items": _EVIDENCE_ITEM,
                    "description": text.EVIDENCE + " Use [] when there is none.",
                },
                "searches": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": text.SEARCHES + " Use [] when there is none.",
                },
                "upgrade_notes": {
                    "type": "string",
                    "description": text.UPGRADE_NOTES + ' Use "" if you did not check.',
                },
                "effort": {
                    "type": "string",
                    "enum": ["S", "M", "L", ""],
                    "description": text.EFFORT + ' Use "" if you do not know.',
                },
                "suggested_fix": {
                    "type": "string",
                    "description": text.SUGGESTED_FIX + ' Use "" if you have none.',
                },
            }
        ),
    ),
]


class ProjectFiles:
    def __init__(self, project: Path) -> None:
        self.root = project.resolve()

    def run(self, name: str, arguments: dict[str, Any]) -> str:
        """Run a reading tool. Raises ToolError with a message for the model."""
        try:
            if name == "search_code":
                return self.search_code(str(arguments["text"]))
            if name == "read_file":
                return self.read_file(
                    str(arguments["path"]),
                    int(arguments.get("start") or 1),
                    int(arguments.get("line_count") or 200),
                )
            if name == "list_files":
                return self.list_files(str(arguments.get("folder") or "."))
        except (KeyError, TypeError, ValueError) as error:
            raise ToolError(f"Wrong input for {name}: {error}") from error
        except OSError as error:
            raise ToolError(f"Could not read it: {error.strerror or error}") from error
        raise ToolError(f"There is no tool called {name}.")

    def _inside(self, relative: str) -> Path:
        path = (self.root / relative).resolve()
        if not path.is_relative_to(self.root):
            raise ToolError(f"{relative} is outside the project.")
        return path

    def _show(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix() or "."

    def list_files(self, folder: str) -> str:
        path = self._inside(folder)
        if not path.is_dir():
            raise ToolError(f"{folder} is not a folder.")
        entries = []
        for child in sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name)):
            if child.is_dir():
                if child.name not in INSTALLED_FOLDERS:
                    entries.append(self._show(child) + "/")
            elif not is_secret_file(child):
                entries.append(self._show(child))
        shown = entries[:_MAX_ENTRIES]
        more = len(entries) - len(shown)
        return "\n".join(shown + ([f"... and {more} more"] if more else [])) or "(empty)"

    def read_file(self, relative: str, start: int, count: int) -> str:
        path = self._inside(relative)
        if not path.is_file():
            raise ToolError(f"{relative} is not a file.")
        if is_secret_file(path):
            raise ToolError(f"{relative} may hold a secret, so it is not shown.")
        if _is_own_report(path):
            raise ToolError(f"{relative} is a Vulntracer report, not the project's code.")
        if path.stat().st_size > _MAX_BYTES:
            raise ToolError(f"{relative} is too large to read.")
        content = path.read_bytes()
        if b"\0" in content[:1024]:
            raise ToolError(f"{relative} is not a text file.")
        lines = content.decode("utf-8", "replace").splitlines()
        start = max(start, 1)
        count = min(max(count, 1), _MAX_LINES)
        chosen = lines[start - 1 : start - 1 + count]
        if not chosen:
            return f"{relative} has {len(lines)} lines."
        end = start + len(chosen) - 1
        body = "\n".join(f"{n}: {line[:_MAX_LINE_CHARS]}" for n, line in enumerate(chosen, start))
        return f"{relative}, lines {start}-{end} of {len(lines)}:\n{body}"

    def search_code(self, wanted: str) -> str:
        if not wanted.strip():
            raise ToolError("Give some text to search for.")
        found: list[str] = []
        total = 0
        for path in walk_files(self.root, include_generated=True):
            if path.name in _PACKAGE_FILES or is_secret_file(path) or _is_own_report(path):
                continue
            try:
                if not path.resolve().is_relative_to(self.root):
                    continue  # a link to a file outside the project
                if path.stat().st_size > _MAX_BYTES:
                    continue
                content = path.read_bytes()
            except OSError:
                continue
            if b"\0" in content[:1024]:
                continue
            for number, line in enumerate(content.decode("utf-8", "replace").splitlines(), 1):
                if wanted in line:
                    total += 1
                    if len(found) < _MAX_MATCHES:
                        found.append(f"{self._show(path)}:{number}: {line.strip()[:200]}")
        if not total:
            return f"No lines contain {wanted!r}."
        more = f"\n... and {total - len(found)} more" if total > len(found) else ""
        return f"{total} lines contain {wanted!r}:\n" + "\n".join(found) + more
