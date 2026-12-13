#!/bin/sh
# Simulate only the network-facing CLI calls, using the real archive and installer.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home" BUNDLE="$(cd "$1" && pwd)" PATH="$tmp:$PATH"
mkdir "$HOME"
cat > "$tmp/gh" <<'MOCK'
#!/bin/sh
set -eu
case "$*" in
    "run list --repo Dracoonghost/agent-dependency-guard --commit "*" --event push --status success "*) echo 123;;
    "run download 123 --repo Dracoonghost/agent-dependency-guard --name "*" --dir "*)
        while [ "$1" != "--dir" ]; do shift; done
        mkdir "$2"
        cp "$BUNDLE/"* "$2/"
        printf 'exit 99\n' > "$2/install.sh"
        if [ -n "${MODIFIED:-}" ]; then printf corrupt >> "$2/adg"; fi
        ;;
    "run view 123 --repo Dracoonghost/agent-dependency-guard --log")
        if [ -z "${BAD_LOG:-}" ]; then printf 'build job 2026-01-01 '; awk '$2=="adg" {print "ADG_BINARY_SHA256=" $1}' "$BUNDLE/SHA256SUMS"; fi;;
    *) exit 1;;
esac
MOCK
chmod 700 "$tmp/gh"
if BAD_LOG=1 sh packaging/install-preview.sh; then exit 1; fi
if MODIFIED=1 sh packaging/install-preview.sh; then exit 1; fi
test ! -e "$HOME/.local/bin/adg"
sh packaging/install-preview.sh
"$HOME/.local/bin/adg" doctor >/dev/null
