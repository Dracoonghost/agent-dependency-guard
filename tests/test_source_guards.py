"""Inert syntax samples. ADG receives data only and never runs these strings."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_phase1 import archive, rules
from test_workspace import ADG

PATH_GUARD = "source.partial-path-guard"
HEADER = "source.blob-header-reread"
UPDATE = """function sample(doc, part) {
  if (part === 'prototype' || part === '__proto__') return;
  doc[part] = placeholder(doc[part] || {});
}"""
BLOB = """if (probe.isBlobLike(sample) && sample.type) {
  out.push('Content-Type', sample.type)
}"""
POSITIVE = [
    (PATH_GUARD, "js", UPDATE),
    (PATH_GUARD, "ts", UPDATE.replace("part", "field").replace("doc", "store")),
    (PATH_GUARD, "cjs", UPDATE.replace("return;", "{ return; } /* audit */ if (items.length > 0)")
     .replace("part === 'prototype'", "'prototype' == part")),
    (PATH_GUARD, "js", UPDATE.replace("|| {}", "?? {}").replace("return;", "throw problem;")),
    (PATH_GUARD, "mjs", UPDATE.replace("part === '__proto__'", "('__proto__' === part)")
     .replace("return;", "{ /* inert */ return; }")),
    (PATH_GUARD, "js", "/* isSafe(part) */" + UPDATE.replace("\n", "")),
    (HEADER, "js", BLOB),
    (HEADER, "ts", BLOB.replace("sample", "obj").replace("out.push", "headers.append")),
    (HEADER, "cjs", BLOB.replace("probe.isBlobLike(sample)", "sample instanceof Blob")
     .replace("sample.type", "sample['type']").replace("push", "setHeader")),
    (HEADER, "mjs", BLOB.replace("probe.", "").replace("&&", "&& ready &&")
     .replace("push", "set").replace("Content-Type", "content-type")),
    (HEADER, "js", "/* validateHeaderValue(snapshot) */ " + BLOB.replace("\n", "")),
    (HEADER, "js", BLOB.replace("sample.type", "(sample.type)").replace("out.", "out /* note */ .")),
]
NEGATIVE = [
    UPDATE.replace(") return", " || part === 'constructor') return"),
    UPDATE.replace("part === 'prototype'", "other === 'prototype'"),
    UPDATE.replace("doc[part] =", "other[part] ="),
    UPDATE.replace("doc[part] ||", "doc[other] ||"),
    UPDATE.replace("doc[part] || {}", "{}"),
    UPDATE.replace("return;", "return; if (!permitted(part)) return;"),
    UPDATE.replace("return;", "return; if (Object.hasOwn(doc, part))"),
    UPDATE.replace("return;", "return; } function other(doc, part) {"),
    UPDATE.replace("return;", "observe(part);"),
    UPDATE.replace("prototype", "ordinary"),
    BLOB.replace("sample.type)", "snapshot)", 2),
    BLOB.replace("sample.type)", "other.type)", 1),
    BLOB.replace("isBlobLike(sample)", "isBlobLike(other)"),
    BLOB.replace("Content-Type", "Example"),
    BLOB.replace("sample.type)", "isValidHeaderValue(snapshot))", 1)
        .replace(", sample.type", ", snapshot"),
    BLOB.replace(", sample.type", ", checked(sample.type)"),
    BLOB.replace("out.push", "out.log"),
    BLOB.replace("isBlobLike", "isFile"),
    BLOB.replace("&&", "||"),
    BLOB.replace("out.push", "if (checked(sample.type)) out.push").replace(", sample.type", ", snapshot"),
    BLOB.replace("out.push", "const example = () => out.push"),
    "// " + UPDATE.replace("\n", " "),
    "const note = " + json.dumps(BLOB),
]


TRAVERSE = """if (!store[k] || !isObject(store[k])) { store[k] = []; }
visit(entry, store[k])"""
QUERY = "const field = query[k] || (query[k] = {}); field.$eq = sample"
LIMIT = "let n = typeof req.limit !== 'number' ? bytes.parse(req.limit || '4kb') : req.limit"
DEDUP = """function sample() { const fields = Array.prototype.concat.apply([], arguments);
return fields.filter((item, offset) => offset === fields.indexOf(item)); }"""
INDEXES = "const rows = indicesOf(label, '.').filter(i => /abc/.test(label))"
TASK = "spawn(process.execPath, ['--strip-types', driver, context.dir, JSON.stringify(record)])"
OPEN = "const input = channel.pipe(codec.createInflate());"
CHECK = "if (!converter.encodingExists(charset)) return stop();"
READ = "consume(input, options, () => finished());"
STREAM = OPEN + CHECK + READ
POSITIVE.extend([
    ("source.late-charset", "ts", """let decoded: Reader;
     try { decoded = prepare(origin, prefs.inflate); } catch (e) { throw e; }
     settings.encoding = null;
     if (verify && !codes.encodingExists(label)) { /* unsupported */ throw problem; }
     debug('reading'); collect(decoded, function () {});"""),
    ("source.late-charset", "js", STREAM.replace("channel.pipe(codec.createInflate())", "codec.createGunzip()")),
])
INPUT_CASES = [
    ("source.late-charset", STREAM, [
        CHECK + OPEN + READ,
        OPEN + READ + CHECK,
        OPEN + CHECK + READ.replace("input", "different"),
        STREAM.replace("createInflate", "createWriter"),
        STREAM.replace("return stop();", "{ input.destroy(); return stop(); }"),
        STREAM.replace("!converter", "converter"),
        OPEN + "function separate() {" + CHECK + READ + "}",
        OPEN + "input.on('error', handle);" + CHECK + READ,
        OPEN + CHECK + "label(input, options);",
        "try {" + OPEN + "} catch (e) { throw e; }" + CHECK + READ,
        "try { input = codec.createGunzip(); input.on('error', done); } catch (e) { throw e; }" + CHECK + READ,
        "try { input = codec.createGunzip(); } finally { input.destroy(); }" + CHECK + READ,
    ]),
    ("source.indexed-traversal", TRAVERSE, [
        TRAVERSE.replace("!store[k]", "!Object.hasOwn(store,k)"),
        TRAVERSE.replace("isObject(store[k])", "isObject(store[j])"),
        TRAVERSE.replace("visit(entry, store[k])", "visit(entry, other[k])"),
        TRAVERSE.replace("store[k] = []", "store[j] = []"),
    ]),
    ("source.query-operator", QUERY, [
        QUERY.replace("query[k] ||", "getOwn(query,k) ||"),
        QUERY.replace("query[k] =", "other[k] ="),
        QUERY.replace("field.$eq", "other.$eq"),
        QUERY.replace("field.$eq", "field.label"),
    ]),
    ("source.byte-limit", LIMIT, [
        LIMIT.replace("||", "??"), LIMIT.replace("bytes.parse", "JSON.parse"),
        LIMIT.replace(": req.limit", ": other.limit"),
        LIMIT.replace("req.limit ||", "other.limit ||"),
    ]),
    ("source.list-rescan", DEDUP, [
        DEDUP.replace("fields.indexOf", "other.indexOf"),
        DEDUP.replace("indexOf(item)", "indexOf(other)"),
        DEDUP.replace("offset ===", "value ==="),
        DEDUP.replace("return fields.filter", "return other.filter"),
    ]),
    ("source.index-filter", INDEXES, [
        INDEXES.replace("test(label)", "test(other)"),
        INDEXES.replace("i =>", "label =>"),
        INDEXES.replace("/abc/.test(label)", "checked"),
        INDEXES.replace("indicesOf", "capped"),
    ]),
    ("source.typed-task", TASK, [
        TASK.replace("process.execPath", "trusted"),
        TASK.replace("'--strip-types'", "'--permission', '--strip-types'"),
        TASK.replace("context.dir", "context.label"),
        TASK.replace("JSON.stringify(record)", "fixed"),
    ]),
]
POSITIVE.extend((rule, "js", sample) for rule, sample, _ in INPUT_CASES)
NEGATIVE.extend(sample for _, _, cases in INPUT_CASES for sample in cases)


class SourceGuards(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def inspect(self, source, ext="js", extra=None):
        path = self.home / ("input." + ext)
        options = []
        if extra is None:
            path.write_text(source)
        else:
            path = self.home / "example.tgz"
            options = ["--integrity", archive(path, {"other.js": source.encode(), **extra})]
        result = subprocess.run([ADG, "--offline", "--json", "inspect", path, *options],
                                cwd=self.home, env={"HOME": str(self.home), "PATH": ""},
                                capture_output=True, text=True, timeout=20)
        doc = json.loads(result.stdout)
        self.assertFalse(doc["network"] or doc["install_authorized"])
        row, = doc["reports"]
        self.assertEqual(row["assessment"]["advisories"], "NOT_CHECKED")
        self.assertIsNone(row["assessment"]["advisory_decision"])
        self.assertEqual(result.returncode, {"ALLOW": 0, "REVIEW": 10, "UNKNOWN": 12}[row["decision"]])
        return row

    def test_variants(self):
        for i, (rule, ext, source) in enumerate(POSITIVE):
            with self.subTest(index=i, rule=rule):
                row = self.inspect(source, ext)
                self.assertEqual(rules(row), {rule})
                self.assertEqual(row["decision"], "REVIEW")
                self.assertNotIn("placeholder", json.dumps(row))
                self.assertNotIn("isBlobLike", json.dumps(row))

    def test_controls(self):
        for i, source in enumerate(NEGATIVE):
            with self.subTest(index=i):
                row = self.inspect(source)
                self.assertEqual(rules(row), set())
                self.assertEqual(row["decision"], "ALLOW")

    def test_archive_locations_and_gap(self):
        for extra in ({}, {"incomplete.js": b"const ["}):
            row = self.inspect(UPDATE, extra={"item.js": BLOB.encode(), **extra})
            self.assertEqual(row["decision"], "UNKNOWN" if extra else "REVIEW")
            self.assertTrue(row["assessment"]["local_review"])
            self.assertEqual(row["assessment"]["local_incomplete"], bool(extra))
            locations = {x["rule"]: x["subject"] for x in row["findings"]}
            self.assertEqual(locations[PATH_GUARD], "package/other.js:3")
            self.assertEqual(locations[HEADER], "package/item.js:2")

    def test_distinct_rules_survive_truncated_locations(self):
        files = {f"unused{i}.bin": b"raw" for i in range(120)}
        files.update({f"review{i}.js": sample.encode()
                      for i, (_, sample, _) in enumerate(INPUT_CASES)})
        row = self.inspect("// package", extra=files)
        self.assertEqual(row["decision"], "UNKNOWN")
        self.assertIn("source.finding-limit", rules(row))
        self.assertTrue(row["assessment"]["findings_truncated"])
        self.assertTrue(row["assessment"]["local_review"])
        self.assertTrue({k for k, _, _ in INPUT_CASES} <= rules(row))

    def test_input_checks_ignore_comments_and_literals(self):
        for rule, sample, _ in INPUT_CASES:
            with self.subTest(rule=rule):
                row = self.inspect("/* " + sample + " */ const text = " + json.dumps(sample))
                self.assertNotIn(rule, rules(row))
                self.assertFalse(row["assessment"]["findings_truncated"])

    def test_no_cross_member_match(self):
        row = self.inspect("if (isBlobLike(item) && item.type) check(item)",
                           extra={"second.js": b"out.push('Content-Type', item.type)"})
        self.assertEqual(row["decision"], "ALLOW")


if __name__ == "__main__":
    unittest.main()
