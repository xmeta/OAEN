#!/usr/bin/env bash
set -euo pipefail

VERSION="0.11.6"
VENV="${1:-$HOME/.local/share/oaen-slither-$VERSION}"

if [[ -x "$VENV/bin/slither" ]] && [[ "$("$VENV/bin/slither" --version)" == "$VERSION" ]]; then
  echo "$VENV/bin"
  exit 0
fi

python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check --quiet "slither-analyzer==$VERSION"
[[ "$("$VENV/bin/slither" --version)" == "$VERSION" ]]

echo "$VENV/bin"
