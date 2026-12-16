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

# Feed two in-memory File objects through the standalone local reviewer.
python3 - "$tmp/review.html" <<'PY'
from pathlib import Path
import sys
page = Path("docs/adg-review.html").read_text()
smoke = """<script>
(async () => {
  const currentFile = new File(['demo==1.0\\nextra>=2'], 'requirements.txt');
  const oldFile = new File(['demo==1.0'], 'requirements.txt');
  await loadFile([currentFile]);
  await loadFile([oldFile], true);
  if (el('changes').textContent !== '1' || el('results').hidden) return;
  el('filter').value = 'diff';
  el('filter').onchange();
  if (el('rows').children.length !== 1 || !el('rows').textContent.includes('extra')) return;
  el('reset').click();
  if (el('rows').children.length === 0 && el('results').hidden)
    document.body.setAttribute('data-test-result', 'passed');
})();
</script>"""
Path(sys.argv[1]).write_text(page.replace("</body>", smoke + "</body>"))
PY
google-chrome --headless --disable-gpu --disable-background-networking --no-first-run \
  --user-data-dir="$tmp/profile" --virtual-time-budget=5000 --dump-dom "file://$tmp/review.html" > "$tmp/reviewed"
grep -q '<body data-test-result="passed">' "$tmp/reviewed"
