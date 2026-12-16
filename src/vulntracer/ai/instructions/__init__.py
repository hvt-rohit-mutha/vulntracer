"""The one set of instructions that every AI route uses.

Edit the .md files in this folder, never SKILL.md: that file is made from them by
scripts/build_skill.py, and a test fails if the two drift apart.

- AI coding assistants read SKILL.md: skill_header, assistant_steps, investigate, rules,
  without_tools.
- Vulntracer's own AI analysis (vulntracer analyze) uses agent_role, investigate, rules.
"""

from importlib.resources import files

SKILL_PATH = "plugins/vulntracer/skills/vulntracer/SKILL.md"
"""Where the AI coding assistants look for the skill, relative to the repository."""

_SKILL = ("skill_header", "assistant_steps", "investigate", "rules", "without_tools")
_AGENT = ("agent_role", "investigate", "rules")


def part(name: str) -> str:
    return files(__name__).joinpath(f"{name}.md").read_text(encoding="utf-8").strip()


def skill_markdown() -> str:
    """The text of SKILL.md, for the AI coding assistants."""
    return "\n\n".join(part(name) for name in _SKILL) + "\n"


def agent_prompt() -> str:
    """The system prompt for Vulntracer's own AI analysis."""
    return "\n\n".join(part(name) for name in _AGENT) + "\n"
