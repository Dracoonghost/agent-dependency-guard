#!/bin/sh
# Disposable Ubuntu CI runner. Exercise the generated report in an actual browser.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
target/debug/adg ui --demo --output "$tmp/demo.html"
google-chrome --headless --disable-gpu --disable-background-networking --no-first-run \
  --user-data-dir="$tmp/profile" --dump-dom "file://$tmp/demo.html" > "$tmp/rendered"
python3 - "$tmp/rendered" <<'PY'
import sys
from html.parser import HTMLParser
from pathlib import Path

class Report(HTMLParser):
    def __init__(self):
        super().__init__()
        self.values = set()
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.current = tag
        if attrs.get("id") == "decision":
            if "BLOCK" not in attrs.get("class", "").split():
                raise SystemExit("Missing BLOCK badge styling")
            self.current = "decision"

    def handle_endtag(self, tag):
        self.current = None

    def handle_data(self, text):
        self.values.add((self.current, text.strip()))

report = Report()
report.feed(Path(sys.argv[1]).read_text())
expected = {("decision", "BLOCK"), ("td", "demo-helper"), ("code", "import.reserved")}
missing = expected - report.values
if missing:
    raise SystemExit(f"Missing rendered demo values: {sorted(missing)}")
PY
