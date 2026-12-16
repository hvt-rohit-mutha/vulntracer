"""What an AI is shown about one finding, whichever way it is connected."""

from pathlib import Path
from typing import Any

from ..models import Finding
from .evidence import count_matches
from .instructions.tool_text import MAX_DETAILS, NOTE


def brief(project: Path, finding: Finding) -> dict[str, Any]:
    """The finding in full, with long advisory text cut, and where the code mentions the package."""
    mentions = count_matches(project, [finding.package.name], skip=finding.package.locations)
    data = finding.model_dump(mode="json")
    if len(finding.details) > MAX_DETAILS:
        data["details"] = finding.details[:MAX_DETAILS] + " [cut]"
    return {"note": NOTE, "finding": data, "mentions": mentions[0].model_dump()}
