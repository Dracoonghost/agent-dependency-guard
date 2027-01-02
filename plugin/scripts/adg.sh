#!/bin/sh
# Runs the installed adg for the Claude Code plugin.
#   hook   check one shell command before Claude Code runs it
#   serve  offer check_dependency to the agent
set -u
umask 077
cache="${HOME:?}/.adg-cache"

# Fixed places only: a project can put its own "adg" on PATH.
adg=
for path in "$HOME/.local/bin/adg" "$HOME/.cargo/bin/adg" /opt/homebrew/bin/adg /usr/local/bin/adg; do
    if [ -f "$path" ] && [ -x "$path" ]; then
        adg=$path
        break
    fi
done
[ -d "$cache" ] || mkdir "$cache" 2>/dev/null

# What an install command looks like. Only used when there is no adg to read it.
install='(^|[^a-z0-9_-])((npm|pnpm|yarn|bun|pip[0-9.]*|uv|poetry|pipenv|pdm|conda|gem|cargo|go|composer|brew|apt|apt-get)( +[^ ;&|"]+)* +(install|i|add|ci|get|require|sync|dlx)|npx|uvx|bunx|pipx)([^a-z0-9_-]|$)'

case "${1:-}" in
serve)
    if [ -z "$adg" ]; then
        echo "ADG is not installed. Install adg with its mcp feature, then restart Claude Code." >&2
        exit 1
    fi
    exec "$adg" serve --live --offline --cache "$cache"
    ;;
hook)
    event=$(cat)
    if [ -n "$adg" ]; then
        reach=--offline
        [ "${CLAUDE_PLUGIN_OPTION_REGISTRY:-}" = true ] && reach=--registry
        printf '%s' "$event" | "$adg" hook claude "$reach" --cache "$cache" && exit 0
        # The hook exits 0 for every event that it can answer.
        if "$adg" hook --help >/dev/null 2>&1; then
            echo "ADG could not run its check, so it stopped the command. Ask the developer to check the ADG setup." >&2
            exit 2
        fi
    fi
    # No adg that has the hook. Nothing gets checked, so say so for an install.
    # Leave out the event's folder names, and read a new line in it as a space.
    printf '%s' "$event" |
        sed -E -e 's/"(cwd|transcript_path)": *"([^"\\]|\\.)*"//g' -e 's/\\[nrt]/ /g' |
        grep -Eiq "$install" || exit 0
    # The same modes as adg hook: only these can put a question to a person.
    answer=deny
    printf '%s' "$event" | grep -Eq '"permission_mode": *"(default|acceptEdits|plan|auto)"' && answer=ask
    reason="This command was not checked: the ADG plugin is on, and no adg program with the hook was found. Install adg with its mcp feature, or turn the plugin off."
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"%s","permissionDecisionReason":"%s"}}\n' "$answer" "$reason"
    ;;
*)
    echo "usage: adg.sh hook|serve" >&2
    exit 2
    ;;
esac
