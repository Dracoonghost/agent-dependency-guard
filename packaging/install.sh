#!/bin/sh
# Run from a trusted, extracted ADG preview. Never source a network response.
set -eu
umask 077
cd -P "$(dirname "$0")"
case "$HOME" in /*) ;; *) echo "An absolute HOME is required." >&2; exit 2;; esac
hash() {
    if command -v sha256sum >/dev/null; then sha256sum "$1"
    else shasum -a 256 "$1"; fi
}
[ -f adg ] && [ ! -L adg ] && [ -f SHA256SUMS ] || { echo "Incomplete bundle." >&2; exit 2; }
expected=$(awk '$2=="adg" {print $1 "  adg"}' SHA256SUMS)
[ "$(hash adg)" = "$expected" ] || { echo "ADG checksum mismatch." >&2; exit 2; }
dest="$HOME/.local/bin"
mkdir -p "$dest"
if [ -L "$dest/adg" ] || [ -e "$dest/adg" ]; then
    if [ ! -L "$dest/adg" ] && [ -f "$dest/adg" ] && [ -x "$dest/adg" ] && cmp -s adg "$dest/adg"; then
        echo "Already installed at $dest/adg"
        exit 0
    fi
    echo "Existing $dest/adg left unchanged. Move it aside before installing." >&2
    exit 2
fi
tmp=$(mktemp "$dest/.adg.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cp adg "$tmp"
chmod 755 "$tmp"
cmp -s adg "$tmp"
if ! "$tmp" doctor >/dev/null; then
    echo "ADG could not start. Leave macOS protections enabled. See docs/install.md for the local source build." >&2
    exit 2
fi
ln "$tmp" "$dest/adg"
echo "Installed $dest/adg"
case ":$PATH:" in
    *":$dest:"*) echo 'Run adg ui in your project or try adg demo.' ;;
    *) echo 'Run "$HOME/.local/bin/adg" demo or add $HOME/.local/bin to PATH.' ;;
esac
