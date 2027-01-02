"""Opt-in check of tests/agent_packages.json against npm, PyPI and OSV.

Only the public names and versions in that file are sent. Nothing is installed.
Run it when the list changes and before a release. It exits 1 on any difference,
such as an invented name that someone has since registered.
"""
import concurrent.futures
import functools
import json
from pathlib import Path
import urllib.error
import urllib.request

DATA = json.loads((Path(__file__).parent / "agent_packages.json").read_text())


def get(url, body=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "adg-benchmark-check"}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError as error:
        return error.code


def first_release(ecosystem, name):
    """The date of the oldest release still there, or the HTTP status when there is no package."""
    if ecosystem == "npm":
        doc = get("https://registry.npmjs.org/" + name.replace("/", "%2f"))
        if isinstance(doc, int) or not doc.get("versions"):
            return doc if isinstance(doc, int) else 404
        return min(doc["time"][version] for version in doc["versions"])[:10]
    doc = get(f"https://pypi.org/pypi/{name}/json")
    if isinstance(doc, int):
        return doc
    return min(f["upload_time"] for files in doc["releases"].values() for f in files)[:10]


def gone(case):
    """Recorded OSV records that OSV no longer returns for this case."""
    query = {"package": {"name": case["name"], "ecosystem": case["ecosystem"]}}
    if case["version"]:
        query["version"] = case["version"]
    live = set()
    for _ in range(8):
        page = get("https://api.osv.dev/v1/query", query)
        live |= {v["id"] for v in page.get("vulns", []) if not v.get("withdrawn")}
        if "next_page_token" not in page:
            break
        query["page_token"] = page["next_page_token"]
    return sorted({v["id"] for v in case["vulns"]} - live)


if __name__ == "__main__":
    wrong = []
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for group in ("popular", "invented"):
            for ecosystem, names in DATA[group].items():
                found = pool.map(functools.partial(first_release, ecosystem), names)
                for name, got in zip(names, list(found)):
                    want = names[name] if group == "popular" else 404
                    if got != want:
                        wrong.append(f"{group} {ecosystem} {name}: recorded {want}, found {got}")
        for case, missing in zip(DATA["malware"], pool.map(gone, DATA["malware"])):
            if missing:
                wrong.append(f"malware {case['ecosystem']} {case['name']}: OSV no longer returns {missing}")
            want, got = case["published"] or 404, first_release(case["ecosystem"], case["name"])
            if got != want:
                wrong.append(f"malware {case['ecosystem']} {case['name']}: recorded {want}, found {got}")
    print("\n".join(wrong) or "The registries and OSV agree with all 120 recorded packages.")
    raise SystemExit(1 if wrong else 0)
