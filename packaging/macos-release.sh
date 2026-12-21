#!/bin/sh
# Maintainer-only. No automatic publishing, no key export and no ad-hoc signing.
set -eu
umask 077
cd -P "$(dirname "$0")/.."
[ "$(uname -s)" = Darwin ] || { echo "Requires macOS." >&2; exit 2; }
: "${ADG_APP_ID:?Set a Developer ID Application identity}"
: "${ADG_INSTALLER_ID:?Set a Developer ID Installer identity}"
: "${ADG_NOTARY_PROFILE:?Set the name of a stored notarytool keychain profile}"
case "$ADG_APP_ID" in "Developer ID Application: "*) ;; *) exit 2;; esac
case "$ADG_INSTALLER_ID" in "Developer ID Installer: "*) ;; *) exit 2;; esac
security find-identity -v -p codesigning | grep -Fq "\"$ADG_APP_ID\"" || { echo 'Application identity unavailable.' >&2; exit 2; }
security find-identity -v | grep -Fq "\"$ADG_INSTALLER_ID\"" || { echo 'Installer identity unavailable.' >&2; exit 2; }
version=$(awk -F'"' '/^version = / {print $2;exit}' Cargo.toml)
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "Use a reviewed stable version." >&2; exit 2; }
cargo build --release --locked --features mcp
bin=target/release/adg
"$bin" doctor >/dev/null
"$bin" connect --help >/dev/null
if "$bin" stage --help >/dev/null 2>&1; then exit 2; fi
out="$PWD/target/adg-$version-$(uname -m).pkg"
[ ! -e "$out" ] && [ ! -L "$out" ] || exit 2
temp=$(mktemp -d "$PWD/target/notarize.XXXXXXXX")
trap 'rm -rf "$temp"' EXIT
docs="$temp/payload/share/doc/adg"
python3 -I packaging/notices.py > "$temp/THIRD-PARTY-NOTICES.txt"
mkdir -p "$temp/payload/bin" "$docs"
chmod 755 "$temp/payload" "$temp/payload/bin" "$temp/payload/share" "$temp/payload/share/doc" "$docs"
install -m 755 "$bin" "$temp/payload/bin/adg"
install -m 644 LICENSE "$temp/THIRD-PARTY-NOTICES.txt" "$docs/"
codesign --force --options runtime --timestamp --sign "$ADG_APP_ID" "$temp/payload/bin/adg"
codesign --verify --strict --verbose=2 "$temp/payload/bin/adg"
pkgbuild --root "$temp/payload" --install-location /usr/local --ownership recommended \
    --identifier com.github.dracoonghost.adg --version "$version" \
    --sign "$ADG_INSTALLER_ID" --timestamp "$temp/adg.pkg"
pkgutil --check-signature "$temp/adg.pkg"
xcrun notarytool submit "$temp/adg.pkg" --keychain-profile "$ADG_NOTARY_PROFILE" --wait --output-format json > "$temp/result.json"
[ "$(plutil -extract status raw "$temp/result.json")" = Accepted ] || { echo 'Apple did not accept the package.' >&2; exit 2; }
xcrun stapler staple "$temp/adg.pkg"
xcrun stapler validate "$temp/adg.pkg"
spctl --assess --type install -vv "$temp/adg.pkg"
ln "$temp/adg.pkg" "$out"
shasum -a 256 "$out"
