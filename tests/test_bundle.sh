#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home with spaces"
test "$(cd "$1" && ls -A | LC_ALL=C sort)" = "$(printf '%s\n' LICENSE SHA256SUMS START.md THIRD-PARTY-NOTICES.txt adg install.sh)"
cp "$1/"* "$tmp/"
grep -q 'yara-x 1.25.0' "$tmp/THIRD-PARTY-NOTICES.txt"
grep -q 'tree-sitter-typescript ' "$tmp/THIRD-PARTY-NOTICES.txt"
grep -Fq 'Copyright (c) 2017 Max Brunsfeld' "$tmp/THIRD-PARTY-NOTICES.txt"
grep -Fq 'Copyright (c) 2024. The YARA-X Authors.' "$tmp/THIRD-PARTY-NOTICES.txt"
grep -Fq 'Author as listed in Cargo.toml: d.maetzke@bpressure.net' "$tmp/THIRD-PARTY-NOTICES.txt"
(cd "$tmp" && if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi)
chmod 644 "$tmp/adg"
cd "$tmp"
sh install.sh
sh install.sh
"$HOME/.local/bin/adg" demo >/dev/null
"$HOME/.local/bin/adg" init --json >/dev/null
cmp adg "$HOME/.local/bin/adg"
"$HOME/.local/bin/adg" ui --demo --output demo.html
grep -q 'Dependency review' demo.html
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
