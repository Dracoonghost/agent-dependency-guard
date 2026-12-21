#!/bin/sh
# Build a distribution candidate from a reviewed source tree and local dependencies.
set -eu
cd -P "$(dirname "$0")/.."
: "${HOME:?absolute home directory needed}"
case "$HOME" in /*) ;; *) exit 2;; esac
cache=${CARGO_HOME:-"$HOME/.cargo"}
case "$cache" in /*) ;; *) cache="$PWD/$cache";; esac
cache=$(cd -P "$cache" && pwd -P)
target=${CARGO_TARGET_DIR:-"$PWD/target"}
mkdir -p "$target"
target=$(cd -P "$target" && pwd -P)
case "$PWD:$HOME:$cache:$target" in *"$(printf '\037')"*) exit 2;; esac
sep=$(printf '\037')
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build/user${sep}--remap-path-prefix=$PWD=/build/adg${sep}-Cstrip=symbols"
# CI and container builds can place the registry outside the user home.
case "$cache/" in
    "$HOME/"*|"$PWD/"*) ;;
    *) CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}${sep}--remap-path-prefix=$cache=/build/cargo" ;;
esac
case "$target/" in
    "$HOME/"*|"$PWD/"*) ;;
    *) CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}${sep}--remap-path-prefix=$target=/build/out" ;;
esac
# Native parser assertions retain C __FILE__ values independently of rustc.
if [ "$(uname -s)" = Linux ]; then
    maps=$(python3 -I - "$cache" "$target" "$PWD" <<'PY'
import shlex, sys
print(shlex.join(f"-ffile-prefix-map={src}=/build/{dst}"
                 for src, dst in zip(sys.argv[1:], ["cargo", "out", "adg"])))
PY
    )
    export CC_SHELL_ESCAPED_FLAGS=1
    export CFLAGS="${CFLAGS:-} $maps" CXXFLAGS="${CXXFLAGS:-} $maps"
fi
cargo build --release --locked --offline --features mcp
bin="$target/release/adg"
for prefix in "$HOME/" "$PWD/" "$cache/" "$target/"; do
    if LC_ALL=C grep -aFq -- "$prefix" "$bin"; then
        echo 'Local build paths in release executable.' >&2
        exit 1
    else
        [ "$?" = 1 ] || exit 1
    fi
done
"$bin" --version
"$bin" --offline doctor
