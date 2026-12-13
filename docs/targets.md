# Review a locked Python dependency graph

The input to `adg plan` is a small ADG JSON document for one target. It is not a pip requirements file or a uv.lock. It selects existing wheels and lists their SHA-256 digests. Obtain the expected hashes through a trusted channel. Changing both a wheel and an untrusted lock defeats the comparison.

## Run an example

From the project root with Python 3.10+ for the fixture generator and adg on your path, choose a fresh directory.

```sh
mkdir -p target
python3 examples/fixtures.py target/lock-demo
adg --policy examples/demo.toml plan target/lock-demo/review.json --json
```

The last command intentionally exits 11. The JSON graph shows how sample-app brings in demo-helper. The fictional demo policy disables mandatory advisory lookups. Never use it as a general security policy.

## File format

Here is an illustrative lock. Replace the placeholder digest and filename with the real values for a local, trusted input. Put every selected wheel next to the JSON file.

```json
{
  "schema_version": 1,
  "target": {"python_full_version": "3.12.2", "sys_platform": "linux"},
  "roots": ["example[web]==1.0"],
  "wheels": [
    {
      "filename": "example-1.0-py3-none-any.whl",
      "sha256": "replace-with-64-lowercase-hex-digits"
    }
  ]
}
```

Supply one numeric release per distribution, including every active transitive dependency. Each root must specify an exact release. Optionally list extras in brackets. Requested extras must be declared in Provides-Extra. ADG traverses the base requirements plus each requested extra, including those discovered later in a cycle. An undeclared extra or missing dependency yields UNKNOWN unless a stronger finding applies.

## Supported conditions

The optional target declares a numeric Python 3.x.y release and one of linux, darwin or win32. The graph digest includes the declaration. ADG checks numeric Requires-Python against this target when provided. It does not verify the installed interpreter or machine.

| Marker | Supported comparisons |
|---|---|
| python_version | Major and minor release with ==, !=, &lt;, &lt;=, &gt;, &gt;= |
| python_full_version | Full numeric release with the same operators |
| sys_platform | Exact string equality or inequality |
| extra | Normalized extra equality or inequality, including the base empty value |

Put the variable on the left and a quoted literal on the right. Separate comparisons with spaced `and` or `or`. AND takes precedence. For example, `Requires-Dist: client>=1.2; extra == 'web' and python_version >= '3.10'` selects client for the web extra on matching interpreters.

This is a strict subset of the [Python dependency specification](https://packaging.python.org/en/latest/specifications/dependency-specifiers/). Parenthesized marker groups, other variables, membership operators, direct URLs and nonnumeric releases are unsupported. Missing target evidence for a platform or Python condition produces UNKNOWN. Lock reviews bound work and stop on excessive graphs. Inspect `graph.edges`, `graph.active_extras`, `graph.target` and `checks.graph`. All supplied wheels still undergo inventory checks.
