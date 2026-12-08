#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
python scripts/validate_pack.py
python scripts/next_packet.py
python scripts/render_luna_context.py
printf '\nOpen .luna/context.md and prompts/AUTONOMOUS_BUILD_LUNA.md in Codex.\n'
