"""Refresh the generated delivery summary in CURRENT_STATE from existing records."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

START = "<!-- generated-platform-status:start -->"
END = "<!-- generated-platform-status:end -->"
ROOT = Path(__file__).resolve().parents[1]


def revision(value: Any) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) else "unknown"


def render(state: dict[str, Any]) -> str:
    recovery = state.get("gitea_28_runtime_recovery_20261008", {})
    packets = state.get("packets", {})
    completed = sum(value == "completed" for value in packets.values())
    delivery = state.get("release_checkout_recovery_20261014", {})
    protected_source = recovery.get("protectedReleaseSource")
    run = recovery.get("normalReleaseRun")
    if isinstance(delivery, dict) and "successorProtectedRevision" in delivery:
        protected_source = delivery["successorProtectedRevision"]
        run = delivery.get("successorNativeRun")
    run_id = str(run) if type(run) is int and run > 0 else "unknown"
    return "\n".join(
        [
            START,
            "## Generated delivery summary",
            "",
            "Source: BUILD_STATE.json. Regenerate with `python scripts/render_platform_status.py`.",
            "Packet completion is not evidence of the current production release.",
            "",
            "| Boundary | Recorded evidence |",
            "| --- | --- |",
            f"| Qualified source | `{revision(state.get('last_verified_commit'))}` |",
            f"| Protected release source | `{revision(protected_source)}` |",
            f"| Observed running Gitea component | `{revision(recovery.get('runtimeBuildSha'))}` |",
            f"| Canonical image run | {run_id} |",
            f"| Packet records | {completed}/{len(packets)} completed |",
            "",
            "A recorded runtime revision is a point-in-time observation, not a fresh health check.",
            "CI, image production, merge and runtime acceptance remain separate release gates.",
            END,
        ]
    )


def update(text: str, block: str) -> str:
    if START in text:
        if text.count(START) != 1 or text.count(END) != 1:
            raise ValueError("invalid generated status markers")
        before, rest = text.split(START, 1)
        _, after = rest.split(END, 1)
        return before + block + after
    return text.replace("# Current State\n", f"# Current State\n\n{block}\n", 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = ROOT / "CURRENT_STATE.md"
    text = path.read_text(encoding="utf-8")
    expected = update(
        text, render(json.loads((ROOT / "BUILD_STATE.json").read_text(encoding="utf-8")))
    )
    if args.check:
        return 0 if text == expected else 1
    path.write_text(expected, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
