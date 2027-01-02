# Reviewing Python projects

## Start in a project directory

```sh
adg scan .
adg diff
adg scan . --wheelhouse ./wheels --json
```

The scanner reads a single manifest in the specified directory. It does not recurse, run build scripts, activate virtual environments or select a project policy. Select a supported file by name to disambiguate inputs. For a single lock beside pyproject.toml, the lock wins. All other combinations require an explicit file. ADG does not validate lock freshness against pyproject.toml.

| File | What is compared or scanned |
|---|---|
| uv.lock | Format version 1, releases from public PyPI including pre-releases and post-releases, excluding the local editable or virtual root at the project directory |
| poetry.lock | Poetry lock versions 2.0 and 2.1, releases with default registry sources |
| requirements.txt | Simple package names, exact pins and numeric constraints, backslash continuations, whole-line comments and SHA-256 options |
| pyproject.toml | Static project.dependencies only. No optional, build, tool-specific or group dependencies |

Lock inventories include the selected file's package records across groups. No target filtering, edge reconstruction or version solving takes place in this command. A lock can hold one name at several versions, for different systems or Python releases, and each is checked. A name listed twice in requirements.txt or pyproject.toml, an unsupported entry, a direct reference, a marker in a requirement line, a local version such as `1.0+cpu` and a custom lock source cause UNKNOWN. Use [ADG plan](targets.md) for a target-specific graph.

## What is read for each package

ADG reads one wheel for each version. It takes the wheel for every system when there is one. Otherwise it takes the compiled wheel for the system it runs on, then the one for Linux on x86-64, and in each case the one for the newest CPython. An install on another system or Python can get another file.

- Every file that a lock or a `--hash` option names must be one that PyPI lists for that release, with that hash. Otherwise the result is BLOCK (`project.hash`). This covers the files for other systems and the source archive, which ADG does not download. A local `--wheelhouse` has no such list.
- Compiled files get a signature scan and no review of their code. The report counts them under `compiled-code`.
- A release with no wheel in the lock is `project.no-wheel`. ADG does not open source archives.
- A wheel ADG cannot take apart is `project.artifact-unavailable`. Among the reasons: a pure wheel over 50 MiB, a compiled one over 100 MiB, or a file inside it over 25 MiB or 256 MiB. A wheel it reads only in part leaves the result UNKNOWN. That happens with more than 16 MiB of source, or 64 MiB in a compiled wheel, and with one file too large or too dense for the parser. Some widely used packages ship such a file among their tests.

## Evidence and privacy

The default is offline. The JSON project field lists canonical names, constraints, the hashes of the files the input names and, under `others`, further versions of a name. A range can be compared but cannot identify exact bytes. For a range or unsupported lock, supply exact pins or use the local resolver below. Without wheel bytes or fresh required advisories the default decision is UNKNOWN unless a stronger block applies. Review the checks and findings even for incomplete results.

- To inspect local files, supply a directory of matching wheels with --wheelhouse. Any listed compatible SHA-256 constraints are mandatory. Missing artifacts remain incomplete. A changed wheel that still parses but differs from its locked hashes triggers BLOCK.
- To use previously collected registry evidence, set --cache to a private directory. Never trust shared caches.
- To query public names explicitly, run `adg --public --cache "$HOME/.adg-cache" scan ./requirements.txt`. Only do this when every name is public. With --wheelhouse, public mode uses OSV for advisories but reads the supplied wheel bytes locally. Index and artifact URLs in a lock are never used as network destinations.
- Inventory bounds are 4 MiB per manifest and 1,000 packages. One run reads up to 2 GiB of wheels and reports `project.limit` past that. A partial scan is never a project-wide installation approval.

## Compare declarations

```sh
adg diff
adg diff --before ./baseline ./candidate --json
adg diff --before ./baseline/uv.lock ./candidate/uv.lock
```

Without --before, ADG invokes /usr/bin/git to read matching manifest blobs from HEAD in a trusted local checkout. This includes both staged and unstaged file content in the working tree comparison. Use explicit inputs outside Git or when a manifest was renamed. The two-input form requires no Git process.

The diff compares canonical package names, numeric constraints, versions and hash sets. It reports added, removed, changed and hashes_changed entries. A complete comparison exits 0 even if differences exist. A missing baseline or unsupported input exits 2. A manifest digest can change even when the compared entries are identical. The diff does not evaluate vulnerability status, dependency edges, group membership, markers or publisher authenticity.

## Experimental local resolution

Use this only in an isolated development environment. It needs a trusted absolute Python 3 interpreter path, the pinned [pip 26.2.1 wheel](https://pypi.org/project/pip/26.2.1/) and a directory containing only supported candidate wheels. This example uses harmless fixtures from a fresh repository checkout. The first step downloads only the resolver tool. It does not install it.

```sh
python3 -m pip download --no-deps --only-binary=:all: --require-hashes -r tests/resolver-tool.txt -d target/tool
mkdir -p target/candidates
python3 examples/fixtures.py target/resolver-example
cp target/resolver-example/*.whl target/candidates/
adg --policy examples/demo.toml resolve 'sample-app>=1' \
  --python "$(command -v python3)" \
  --pip-wheel target/tool/pip-26.2.1-py3-none-any.whl \
  --wheelhouse target/candidates
```

Expect exit 11. The synthetic application requires demo-helper, which provides a module under demo_sdk. The demonstration policy disables mandatory advisories for fictional inputs. For real checks use a trusted policy and fresh --cache evidence.

The resolver accepts one numeric requirement with a simple distribution name. Every candidate must pass static parsing before pip starts. URL dependencies, markers, extras, source archives, unsupported layouts and mixed directories are rejected. A trusted interpreter runs the hash-pinned pip tool with a private copy of the candidates, no index, no installed packages, no build sources, no cache and a 30-second timeout. ADG checks each returned local file, name, release and hash, then recomputes graph closure from the selected wheels. Neither unselected candidates nor the pip result are installation permissions.

The process has no OS-enforced isolation. Run with least privilege. No installation occurs, and --public is rejected for resolve. See [security boundaries](../SECURITY.md).
