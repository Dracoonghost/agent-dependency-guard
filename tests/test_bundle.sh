#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home with spaces"
tar -xzf "$1" -C "$tmp"
cd "$tmp"
sh install.sh
sh install.sh
"$HOME/.local/bin/adg" demo >/dev/null
"$HOME/.local/bin/adg" init --json >/dev/null
cmp adg "$HOME/.local/bin/adg"
printf existing > "$HOME/.local/bin/adg"
if sh install.sh; then exit 1; fi
test "$(cat "$HOME/.local/bin/adg")" = existing
rm "$HOME/.local/bin/adg"
ln -s "$HOME/unrelated" "$HOME/.local/bin/adg"
if sh install.sh; then exit 1; fi
test ! -e "$HOME/unrelated"
rm "$HOME/.local/bin/adg"
printf corrupt >> adg
if sh install.sh; then exit 1; fi
test ! -e "$HOME/.local/bin/adg"
