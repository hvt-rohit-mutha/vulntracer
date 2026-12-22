"""The plugin files for the AI tools must agree with each other and with the program."""

import json
import re
from pathlib import Path

import pytest

from vulntracer import __version__
from vulntracer.ai.assistant_server import create_server
from vulntracer.ai.instructions import agent_prompt, skill_markdown

ROOT = Path(__file__).parent.parent
PLUGIN = ROOT / "plugins" / "vulntracer"


@pytest.mark.parametrize("folder", [".", ".claude-plugin", ".cursor-plugin", ".antigravity-plugin"])
def test_every_manifest_has_the_program_version(folder):
    manifest = json.loads((PLUGIN / folder / "plugin.json").read_text())

    assert (manifest["name"], manifest["version"]) == ("vulntracer", __version__)


@pytest.mark.parametrize("name", [".mcp.json", "mcp.json", "mcp_config.json"])
def test_every_tool_starts_the_same_command(name):
    server = json.loads((PLUGIN / name).read_text())["mcpServers"]["vulntracer"]

    assert [server["command"], *server["args"]] == ["vulntracer", "mcp"]


@pytest.mark.parametrize("folder", [".claude-plugin", ".cursor-plugin", ".agents/plugins"])
def test_every_marketplace_points_to_the_plugin(folder):
    (entry,) = json.loads((ROOT / folder / "marketplace.json").read_text())["plugins"]
    source = entry["source"]

    assert (ROOT / (source if isinstance(source, str) else source["path"])) == PLUGIN


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
async def test_the_skill_names_only_tools_that_exist():
    text = (PLUGIN / "skills" / "vulntracer" / "SKILL.md").read_text(encoding="utf-8")
    tools = {tool.name for tool in await create_server().list_tools()}

    assert set(re.findall(r"`((?:scan|get|record|write|email)_\w+)`", text)) == tools


def test_the_skill_is_built_from_the_shared_instructions():
    """SKILL.md is generated: edit ai/instructions, then run scripts/build_skill.py."""
    text = (PLUGIN / "skills" / "vulntracer" / "SKILL.md").read_text(encoding="utf-8")

    assert text.replace("\r\n", "\n") == skill_markdown(), "Run: python scripts/build_skill.py"


@pytest.mark.parametrize("prompt", [skill_markdown, agent_prompt], ids=["skill", "agent"])
def test_every_ai_is_told_to_suggest_fixes_and_never_change_files(prompt):
    text = prompt()

    assert "Never edit, create or delete" in text
    assert "`suggested_fix`" in text


def test_the_assistant_is_told_to_use_the_reports_words():
    text = skill_markdown()

    assert 'never "confirmed"' in text
    assert "risk the report gives" in text
    assert "every finding you did not investigate" in text


def test_the_skill_is_chosen_for_plain_requests():
    description = skill_markdown().split("description:", 1)[1].split("\n", 1)[0]

    for words in ("scan", "security issues", "what to fix", "dependencies"):
        assert words in description
