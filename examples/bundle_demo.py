"""Rebuild the CLI's inert demo inputs. No downloads or installed packages."""
import base64
import json
import tempfile
from pathlib import Path
from fixtures import demo


def bundle():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        demo(root, stored=True)
        return json.dumps({p.name: base64.b64encode(p.read_bytes()).decode("ascii")
                           for p in sorted(root.iterdir())}, indent=2) + "\n"


if __name__ == "__main__":
    Path(__file__).with_name("demo.json").write_text(bundle(), encoding="utf8")
