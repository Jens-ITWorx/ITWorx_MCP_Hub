#!/bin/sh
set -eu

# Application dependencies are already installed in the locked /opt/venv.
# Remove the unused global installers and their actual vendored code, including
# ensurepip's bootstrap wheel. Never remove package metadata to hide findings.
/usr/local/bin/python -m pip uninstall --yes uv pip
rm -rf /usr/local/lib/python3.13/ensurepip
/usr/local/bin/python -c 'import importlib.util; assert all(importlib.util.find_spec(name) is None for name in ("pip", "uv", "ensurepip"))'
