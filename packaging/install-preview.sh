#!/bin/sh
# Fetch only this checkout's successful push build from the upstream repository.
set -eu
umask 077
cd -P "$(dirname "$0")/.."
repo=Dracoonghost/agent-dependency-guard
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) artifact=adg-macOS-ARM64; archive=adg-Darwin-arm64.tar.gz ;;
    Linux-x86_64) artifact=adg-Linux-X64; archive=adg-Linux-x86_64.tar.gz ;;
    *) echo "No matching preview. See docs/install.md for the source build." >&2; exit 2 ;;
esac
command -v gh >/dev/null || { echo "Use GitHub CLI or download the archive as described in docs/install.md." >&2; exit 2; }
sha=$(git rev-parse --verify HEAD)
export GH_HOST=github.com GH_PROMPT_DISABLED=1
run=$(gh run list --repo "$repo" --commit "$sha" --event push --status success \
    --json workflowName,databaseId --jq '[.[] | select(.workflowName=="Check")][0].databaseId // empty')
case "$run" in ''|*[!0-9]*) echo "No successful preview for $sha. See docs/install.md." >&2; exit 2;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
echo "Checking $repo build $run for $sha"
gh run download "$run" --repo "$repo" --name "$artifact" --dir "$tmp/download"
gh run view "$run" --repo "$repo" --log > "$tmp/build.log"
expected=$(awk -v name="$archive" '$NF==name && length($(NF-1))==64 && $(NF-1) ~ /^[0-9a-f]+$/ {print $(NF-1)}' "$tmp/build.log" | sort -u)
file="$tmp/download/$archive"
test -f "$file" && test ! -L "$file" || exit 2
if command -v sha256sum >/dev/null; then actual=$(sha256sum "$file")
else actual=$(shasum -a 256 "$file"); fi
[ "$expected" = "${actual%% *}" ] || { echo "Build log checksum missing or mismatched." >&2; exit 2; }
mkdir "$tmp/install"
tar -xzf "$file" -C "$tmp/install" adg SHA256SUMS
cp packaging/install.sh "$tmp/install/"
sh "$tmp/install/install.sh"
