#!/bin/sh
# Package exactly the reviewed files. Build the MCP binary first.
set -eu
cd "$(dirname "$0")/.."
export COPYFILE_DISABLE=1
bin=target/release/adg
"$bin" doctor >/dev/null
"$bin" connect --help >/dev/null
if "$bin" stage --help >/dev/null 2>&1; then
    echo 'Refusing to distribute a staging build.' >&2
    exit 2
fi
name=adg-$(uname -s)-$(uname -m)
mkdir -p target/bundles
tmp=$(mktemp -d "$PWD/target/bundles/build.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cp "$bin" LICENSE packaging/install.sh packaging/START.md "$tmp/"
(
    cd "$tmp"
    if command -v sha256sum >/dev/null; then sha256sum adg > SHA256SUMS
    else shasum -a 256 adg > SHA256SUMS; fi
    tar -czf archive.tar.gz adg LICENSE SHA256SUMS START.md install.sh
)
mv "$tmp/archive.tar.gz" "target/bundles/$name.tar.gz"
cd target/bundles
if command -v sha256sum >/dev/null; then sha256sum "$name.tar.gz" > "$name.tar.gz.sha256"
else shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256"; fi
cat "$name.tar.gz.sha256"
