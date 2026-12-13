#!/bin/sh
# Disposable Ubuntu CI runner. Exercise the generated report in an actual browser.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
target/debug/adg ui --demo --output "$tmp/demo.html"
google-chrome --headless --disable-gpu --disable-background-networking --no-first-run \
  --user-data-dir="$tmp/profile" --dump-dom "file://$tmp/demo.html" > "$tmp/rendered"
grep -q 'id="decision" class="badge BLOCK">BLOCK' "$tmp/rendered"
grep -q '<td>demo-helper</td>' "$tmp/rendered"
grep -q 'import.reserved' "$tmp/rendered"
