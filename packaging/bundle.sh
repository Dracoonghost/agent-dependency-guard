#!/bin/sh
# GitHub Actions adds the only ZIP. Keep the upload directory flat and fresh.
set -eu
cd -P "$(dirname "$0")/.."
umask 077
case "$#:${1-}" in
    0:|1:--local-review) ;;
    *) echo 'Usage: sh packaging/bundle.sh [--local-review]' >&2; exit 2 ;;
esac
bin="${CARGO_TARGET_DIR:-target}/release/adg"
"$bin" --offline doctor >/dev/null
"$bin" connect --help >/dev/null
if "$bin" stage --help >/dev/null 2>&1; then
    echo 'Refusing to distribute a staging build.' >&2
    exit 2
fi
mkdir -p target
out=$(mktemp -d "$PWD/target/preview.XXXXXXXX")
python3 -I packaging/notices.py "$@" > "$out/THIRD-PARTY-NOTICES.txt"
test -s "$out/THIRD-PARTY-NOTICES.txt"
cp "$bin" LICENSE packaging/install.sh packaging/START.md "$out/"
(
    cd "$out"
    if command -v sha256sum >/dev/null; then sha256sum adg install.sh LICENSE START.md THIRD-PARTY-NOTICES.txt > SHA256SUMS
    else shasum -a 256 adg install.sh LICENSE START.md THIRD-PARTY-NOTICES.txt > SHA256SUMS; fi
    cat SHA256SUMS >&2
    printf 'ADG_BINARY_SHA256=%s\n' "$(awk '$2=="adg" {print $1}' SHA256SUMS)" >&2
)
printf '%s\n' "$out"
