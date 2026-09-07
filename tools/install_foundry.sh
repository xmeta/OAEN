#!/usr/bin/env bash
set -euo pipefail

VERSION="v1.8.1"
ARCHIVE="foundry_v1.8.1_linux_amd64.tar.gz"
SHA256="37b45855232e57624d90113b049ca54f0c92055bb5c1997fcbdc3076c7b89c10"
DEST="${1:-$HOME/.local/bin}"

if [[ -x "$DEST/forge" ]] && "$DEST/forge" --version | grep -q "Version: 1.8.1"; then
  "$DEST/forge" --version | head -1
  exit 0
fi

mkdir -p "$DEST"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

url="https://github.com/foundry-rs/foundry/releases/download/${VERSION}/${ARCHIVE}"
curl --fail --location --silent --show-error "$url" -o "$tmp_dir/$ARCHIVE"

printf '%s  %s\n' "$SHA256" "$tmp_dir/$ARCHIVE" | sha256sum --check --status

tar -xzf "$tmp_dir/$ARCHIVE" -C "$DEST"
"$DEST/forge" --version | head -1
