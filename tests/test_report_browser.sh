#!/bin/sh
# Disposable Ubuntu CI runner. Exercise the generated report in an actual browser.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
adg=${ADG:-target/debug/adg}
"$adg" ui --demo --output "$tmp/demo.html"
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

# Keep the aggregate verdict visible when switching files, filtering or viewing the demo.
mkdir "$tmp/project"
printf '%s\n' '{}' > "$tmp/project/package.json"
printf '%s\n' 'invalid' > "$tmp/project/Cargo.lock"
printf '%s\n' 'example.org/sample v1.0.0 h1:abc' > "$tmp/project/go.sum"
"$adg" ui "$tmp/project" --output "$tmp/project.html"
python3 - "$tmp/project.html" <<'PY'
import sys
from pathlib import Path
page = Path(sys.argv[1])
smoke = """<script>
(() => {
  if (el('overall').textContent !== 'UNKNOWN' || el('decision').textContent !== 'UNKNOWN') return;
  if (el('next').hidden || !el('counts').textContent.includes('2 UNKNOWN')) return;
  const first = el('filename').textContent;
  el('searchFinding').value = 'no-such-rule';
  el('searchFinding').oninput();
  if (!el('shownFindings').textContent.startsWith('0 of 1')) return;
  el('next').click();
  if (el('filename').textContent === first || el('searchFinding').value) return;
  el('source').selectedIndex = 2;
  el('source').onchange();
  if (el('decision').textContent !== 'ALLOW' || el('overall').textContent !== 'UNKNOWN') return;
  if (!el('hint').textContent.includes('Only the manifest')) return;
  el('demo').click();
  if (!el('overall').hidden || el('decision').textContent !== 'BLOCK') return;
  el('project').click();
  if (el('overall').hidden || el('filename').textContent !== first) return;
  document.body.setAttribute('data-test-result', 'passed');
})();
</script>"""
page.write_text(page.read_text().replace("</body>", smoke + "</body>"))
PY
google-chrome --headless --disable-gpu --disable-background-networking --no-first-run \
  --user-data-dir="$tmp/profile" --dump-dom "file://$tmp/project.html" > "$tmp/mixed"
grep -q '<body data-test-result="passed">' "$tmp/mixed"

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
