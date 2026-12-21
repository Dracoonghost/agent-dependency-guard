#!/bin/sh
# Run in an isolated, network-disabled x86-64 Linux build environment.
# This script never pulls an image, installs tooling or publishes an asset.
set -eu
cd -P "$(dirname "$0")/.."
umask 077
case "$#:${1-}" in
    0:|1:--check|1:--local-review) ;;
    *) echo 'Usage: sh packaging/linux-x64.sh [--check|--local-review]' >&2; exit 2 ;;
esac
export CARGO_NET_OFFLINE=true GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file
unset ADG CARGO_BUILD_TARGET GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
target=x86_64-unknown-linux-gnu
ready=1
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ] ||
   [ "$(rustc -vV | awk '/^host:/ {print $2}')" != "$target" ]; then
    echo 'Requires a Linux x86-64 host and matching GNU Rust toolchain.' >&2
    ready=0
fi
for tool in cargo rustfmt cargo-clippy cc c++ git python3 node zip unzip sha256sum; do
    if ! command -v "$tool" >/dev/null; then
        echo "Missing build tool $tool" >&2
        ready=0
    fi
done
if ! cargo metadata --format-version 1 --locked --offline --all-features --filter-platform "$target" >/dev/null; then
    echo 'Locked dependency cache incomplete.' >&2
    ready=0
fi
if ! python3 -I -c 'import tomllib' >/dev/null 2>&1; then
    echo 'Python 3.11 or newer required.' >&2
    ready=0
fi
if [ ! -f "${ADG_TEST_PIP_WHEEL:-}" ] ||
   [ "$(sha256sum "$ADG_TEST_PIP_WHEEL" | awk '{print $1}')" != "$(sed -n 's/^pip==.* --hash=sha256://p' tests/resolver-tool.txt)" ]; then
    echo 'Set ADG_TEST_PIP_WHEEL to the cached wheel pinned in tests/resolver-tool.txt.' >&2
    ready=0
fi
[ "$ready" = 1 ] || exit 2
case "$ADG_TEST_PIP_WHEEL" in /*) ;; *) ADG_TEST_PIP_WHEEL="$PWD/$ADG_TEST_PIP_WHEEL" ;; esac
export ADG_TEST_PIP_WHEEL
[ "${1-}" != --check ] || exit 0

mkdir -p target
# Allow a dedicated build cache across offline runs. Always stage the ZIP
# and comparison fixtures in a fresh directory, separate from Cargo outputs.
stage=$(mktemp -d "$PWD/target/linux-x64.XXXXXXXX")
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$stage"}
case "$CARGO_TARGET_DIR" in /*) ;; *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;; esac
export CARGO_TARGET_DIR
cargo fmt --check
cargo clippy --locked --offline --all-features --all-targets -- -D warnings
cargo test --locked --offline --all-features
cargo build --locked --offline --all-features
ADG="$CARGO_TARGET_DIR/debug/adg" python3 -m unittest discover -s tests -v
node tests/test_browser_review.cjs
sh packaging/build-preview.sh
python3 -I - "$CARGO_TARGET_DIR/release/adg" <<'PY'
from pathlib import Path
import sys
with Path(sys.argv[1]).open("rb") as f:
    header = f.read(20)
if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
    raise SystemExit("Expected a little-endian x86-64 ELF executable")
PY
bundle=$(sh packaging/bundle.sh "$@")
sh tests/test_bundle.sh "$bundle"
# The preview test replaces external delivery with local files. Supply a
# disposable HEAD so the same test also works in a source archive.
fixture="$stage/preview-repo"
git init -q --template= "$fixture"
git -C "$fixture" -c user.name=Fixture -c user.email=test@example.invalid commit -q --allow-empty -m fixture
GIT_DIR="$fixture/.git" sh tests/test_preview.sh "$bundle"
ADG="$bundle/adg" python3 -m unittest discover -s tests -v
asset="$stage/adg-Linux-X64.zip"
if [ "${1-}" = --local-review ]; then asset="$stage/local-review-Linux-X64.zip"; fi
(cd "$bundle" && sha256sum -c SHA256SUMS && zip -X -q "$asset" LICENSE SHA256SUMS START.md THIRD-PARTY-NOTICES.txt adg install.sh)
unzip -q "$asset" -d "$stage/unpacked"
(cd "$stage/unpacked" && sha256sum -c SHA256SUMS && ./adg --offline doctor)
sha256sum "$asset"
