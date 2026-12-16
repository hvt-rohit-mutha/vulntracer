"""Write SKILL.md from the shared instructions in src/vulntracer/ai/instructions.

Run it after editing any of those .md files:

    python scripts/build_skill.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulntracer.ai.instructions import SKILL_PATH, skill_markdown  # noqa: E402


def main() -> None:
    target = ROOT / SKILL_PATH
    target.write_text(skill_markdown(), encoding="utf-8", newline="\n")
    print(f"Wrote {target.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
