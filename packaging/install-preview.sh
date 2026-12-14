#!/bin/sh
# The preview contains no trusted installer code. Always run the reviewed local copy.
set -eu
umask 077
cd -P "$(dirname "$0")/.."
repo=Dracoonghost/agent-dependency-guard
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) artifact=adg-macOS-ARM64 ;;
    Linux-x86_64) artifact=adg-Linux-X64 ;;
    *) echo "No matching preview. See docs/install.md for the source build." >&2; exit 2 ;;
esac
command -v gh >/dev/null || { echo "GitHub CLI required. See docs/install.md for the source build." >&2; exit 2; }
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
file="$tmp/download/adg"
[ -f "$file" ] && [ ! -L "$file" ] || { echo 'Missing preview executable.' >&2; exit 2; }
if command -v sha256sum >/dev/null; then actual=$(sha256sum "$file")
else actual=$(shasum -a 256 "$file"); fi
actual=${actual%% *}
gh run view "$run" --repo "$repo" --log > "$tmp/build.log"
# One digest per platform. Match the entire literal recorded by the build step.
tr -d '\r' < "$tmp/build.log" | grep -Eq "[[:space:]]ADG_BINARY_SHA256=$actual$" || {
    echo "Build log checksum missing or mismatched." >&2; exit 2;
}
mkdir "$tmp/install"
cp "$file" "$tmp/install/adg"
cp packaging/install.sh "$tmp/install/"
printf '%s  adg\n' "$actual" > "$tmp/install/SHA256SUMS"
sh "$tmp/install/install.sh"
