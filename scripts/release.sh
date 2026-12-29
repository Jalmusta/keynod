#!/bin/bash
# Builds a Keynod release on the maintainer's Mac: a clean clone of a v* tag that is on main,
# signed with Developer ID, notarized and stapled, in a signed and notarized DMG.
#
# The signing certificate and the notarization key are never stored in GitHub or CI. They come
# from a secret manager that asks for Touch ID each time, and exist on disk only while this
# script runs. See docs/RELEASING.md for the exact command.
#
# Usage: scripts/release.sh <tag> [--upload | --updater]
#   --updater build a separate native arm64 candidate, locally only; never uploads.
#             Requires authorized public lock/configuration and a separate helper profile.
#   --upload  attach the DMG and its SHA-256 to a draft GitHub release for the tag (never publishes)
#
# Needs in the environment (names only; values come from the secret manager):
#   DEVELOPER_ID_P12            path to the Developer ID Application .p12
#   DEVELOPER_ID_P12_PASSWORD   its password
#   DEVELOPER_ID_PROFILE        path to the Developer ID provisioning profile for <prefix>.app
#   ASC_KEY_PATH                path to the App Store Connect API key (.p8) used by notarytool
#   ASC_API_KEY_ID, ASC_API_ISSUER_ID, KEYNOD_TEAM_ID, KEYNOD_BUNDLE_PREFIX
set -euo pipefail

die() { echo "release: $*" >&2; exit 1; }
step() { echo "==> $*"; }
# Build/source/packaging tools do not need the secret-manager's credential
# variables. The user explicitly trusts reviewed source for the signing run;
# scrubbing these variables reduces accidental inheritance, not same-UID attacks.
without_signing_inputs() {
  /usr/bin/env -u DEVELOPER_ID_P12 -u DEVELOPER_ID_P12_PASSWORD \
    -u DEVELOPER_ID_PROFILE -u DEVELOPER_ID_HELPER_PROFILE \
    -u ASC_KEY_PATH -u ASC_API_KEY_ID -u ASC_API_ISSUER_ID "$@"
}
without_developer_id_inputs() {
  /usr/bin/env -u DEVELOPER_ID_P12 -u DEVELOPER_ID_P12_PASSWORD \
    -u DEVELOPER_ID_PROFILE -u DEVELOPER_ID_HELPER_PROFILE "$@"
}

tag="${1:-}"
upload=false
updater=false
[ -n "$tag" ] || die "usage: scripts/release.sh <tag> [--upload | --updater]"
[ "$#" -le 2 ] || die "unexpected options"
case "${2:-}" in
  --upload) upload=true ;;
  --updater) updater=true ;;
  "") ;;
  *) die "unknown release option" ;;
esac
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "release tags look like v1.2.3 (or v1.2.3-beta.1)"
version="${tag#v}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# The current private preview is not a publishable dependency. Refuse before
# accessing any signing inputs. Validate the exact lock in the cloned tag below.
without_signing_inputs python3 - "$root" <<'LOCK'
import pathlib,runpy,sys
base=pathlib.Path(sys.argv[1])
m=runpy.run_path(str(base/"scripts/resolve-verqod.py"))
if m["load_lock"](base/"scripts/verqod-source.lock.json")["mode"]!="public":
    raise SystemExit("release blocked: public Verqod source pin missing")
LOCK

missing=()
for name in DEVELOPER_ID_P12 DEVELOPER_ID_P12_PASSWORD DEVELOPER_ID_PROFILE ASC_KEY_PATH \
            ASC_API_KEY_ID ASC_API_ISSUER_ID KEYNOD_TEAM_ID KEYNOD_BUNDLE_PREFIX; do
  [ -n "${!name:-}" ] || missing+=("$name")
done
if $updater; then
  for name in DEVELOPER_ID_HELPER_PROFILE VERQOD_PUBLIC_CONFIG; do
    [ -n "${!name:-}" ] || missing+=("$name")
  done
fi
[ "${#missing[@]}" -eq 0 ] || die "missing ${missing[*]} (see docs/RELEASING.md)"
[[ "$KEYNOD_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]] || die "KEYNOD_TEAM_ID must be a 10-character Team ID"
[[ "$KEYNOD_BUNDLE_PREFIX" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || die "KEYNOD_BUNDLE_PREFIX must be a reverse-DNS prefix"
for tool in git xcodebuild xcodegen gh jq python3; do command -v "$tool" > /dev/null || die "$tool is not installed"; done

origin="$(without_signing_inputs git -C "$root" remote get-url origin)"
case "$origin" in
  https://github.com/OnurrUgur/keynod|https://github.com/OnurrUgur/keynod.git|git@github.com:OnurrUgur/keynod.git|git@github.com:OnurrUgur/keynod) ;;
  *) die "release origin is not the official Keynod repository" ;;
esac
out="$root/build/release"

# --- The source: exactly the public tag, and only if it is on main -----------------------------
step "Checking $tag on $origin"
without_signing_inputs git -C "$root" fetch --quiet origin main
remote_tag="$(without_signing_inputs git ls-remote --tags "$origin" "refs/tags/$tag^{}" | cut -f1)"
[ -n "$remote_tag" ] || remote_tag="$(without_signing_inputs git ls-remote --tags "$origin" "refs/tags/$tag" | cut -f1)"
[ -n "$remote_tag" ] || die "$tag isn't on $origin; push the tag first"
without_signing_inputs git -C "$root" cat-file -e "$remote_tag^{commit}" 2> /dev/null || without_signing_inputs git -C "$root" fetch --quiet origin "refs/tags/$tag:refs/tags/$tag"
without_signing_inputs git -C "$root" merge-base --is-ancestor "$remote_tag" origin/main || die "$tag ($remote_tag) isn't on main"

work="$(mktemp -d "${TMPDIR:-/tmp}/keynod-release.XXXXXX")"
chmod 700 "$work"
keychain="$work/signing.keychain-db"
added_profiles=()
old_keychains=()
while IFS= read -r line; do
  line="${line#"${line%%[![:space:]]*}"}"; line="${line#\"}"; line="${line%\"}"
  [ -n "$line" ] && old_keychains+=("$line")
done < <(security list-keychains -d user)

cleanup() {
  status=$?
  security list-keychains -d user -s "${old_keychains[@]}" 2> /dev/null || true
  [ -f "$keychain" ] && security delete-keychain "$keychain" 2> /dev/null || true
  for profile in "${added_profiles[@]+"${added_profiles[@]}"}"; do rm -f "$profile"; done
  rm -rf "$work"
  [ "$status" -eq 0 ] || echo "release: stopped; the temporary keychain, profile and clone were removed" >&2
}
trap cleanup EXIT

step "Cloning $tag"
without_signing_inputs git clone --quiet --depth 1 --branch "$tag" "$origin" "$work/src"
src="$work/src"
[ "$(without_signing_inputs git -C "$src" rev-parse HEAD)" = "$remote_tag" ] || die "the clone of $tag isn't commit $remote_tag"
project_version="$(sed -n 's/^ *CFBundleShortVersionString: *"\([^"]*\)".*/\1/p' "$src/project.yml" | head -1)"
[ "$project_version" = "$version" ] || die "$tag, but project.yml says $project_version; bump project.yml first"

# Materialize the exact reviewed public dependency; never read the caller's sibling
# checkout or use an unpinned SwiftPM version, package cache, or working tree.
without_signing_inputs python3 "$src/scripts/resolve-verqod.py" --locked --release --destination "$work/Verqod"

# Everything that generates code runs before the certificate is in a keychain.
step "Generating the Xcode project"
cat > "$src/Local.xcconfig" <<EOF
KEYNOD_TEAM_ID = $KEYNOD_TEAM_ID
KEYNOD_BUNDLE_PREFIX = $KEYNOD_BUNDLE_PREFIX
KEYNOD_ICLOUD_CONTAINER =
KEYNOD_ENTITLEMENTS = Keynod/KeynodMac.entitlements
EOF
without_signing_inputs make -C "$src" project > /dev/null
without_signing_inputs xcodebuild -version | head -1
build="$work/build"
if $updater; then
  step "Building the separate unsigned helper before loading the signing identity"
  without_signing_inputs xcodebuild -project "$src/Keynod.xcodeproj" -scheme VerqodHelper -configuration Release \
    -destination 'generic/platform=macOS' -derivedDataPath "$build/helper-dd" \
    ARCHS=arm64 ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO -quiet build
fi

# --- Signing identity and profile, only for this run --------------------------------------------
step "Loading the Developer ID certificate into a temporary keychain"
keychain_password="$(openssl rand -hex 24)"
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$DEVELOPER_ID_P12" -k "$keychain" -f pkcs12 -P "$DEVELOPER_ID_P12_PASSWORD" \
  -T /usr/bin/codesign -T /usr/bin/security > /dev/null || die "the .p12 didn't open with its password"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" "$keychain" > /dev/null
security list-keychains -d user -s "$keychain" "${old_keychains[@]}"
identity="$(security find-identity -v -p codesigning "$keychain" \
  | awk -v team="($KEYNOD_TEAM_ID)\"" '/"Developer ID Application: / && index($0, team) { print $2; exit }')"
[ -n "$identity" ] || die "the .p12 holds no valid Developer ID Application identity for $KEYNOD_TEAM_ID"

security cms -D -i "$DEVELOPER_ID_PROFILE" > "$work/profile.plist" 2> /dev/null || die "DEVELOPER_ID_PROFILE isn't a provisioning profile"
read_profile() { /usr/libexec/PlistBuddy -c "Print :$1" "$work/profile.plist" 2> /dev/null || true; }
uuid="$(read_profile UUID)"
expected="$KEYNOD_TEAM_ID.$KEYNOD_BUNDLE_PREFIX.app"
[ "$(read_profile Entitlements:com.apple.application-identifier)" = "$expected" ] || die "the profile isn't for $expected"
[ "$(read_profile ProvisionsAllDevices)" = true ] || die "the profile isn't a Developer ID profile"
for dir in "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles" "$HOME/Library/MobileDevice/Provisioning Profiles"; do
  mkdir -p "$dir"
  if [ ! -e "$dir/$uuid.provisionprofile" ]; then
    cp "$DEVELOPER_ID_PROFILE" "$dir/$uuid.provisionprofile"
    added_profiles+=("$dir/$uuid.provisionprofile")
  fi
done

# --- Build, check, notarize ---------------------------------------------------------------------
step "Archiving and exporting"
architectures='arm64 x86_64'
$updater && architectures='arm64'
without_signing_inputs xcodebuild -project "$src/Keynod.xcodeproj" -scheme Keynod -configuration Release \
  -destination 'generic/platform=macOS' -derivedDataPath "$build/dd" -archivePath "$build/Keynod.xcarchive" \
  ARCHS="$architectures" ONLY_ACTIVE_ARCH=NO \
  CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="$identity" DEVELOPMENT_TEAM="$KEYNOD_TEAM_ID" \
  PROVISIONING_PROFILE_SPECIFIER="$uuid" OTHER_CODE_SIGN_FLAGS="--keychain $keychain --timestamp" \
  -quiet archive
cat > "$build/ExportOptions.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key><string>developer-id</string>
  <key>signingStyle</key><string>manual</string>
  <key>teamID</key><string>$KEYNOD_TEAM_ID</string>
  <key>signingCertificate</key><string>Developer ID Application</string>
  <key>provisioningProfiles</key>
  <dict><key>$KEYNOD_BUNDLE_PREFIX.app</key><string>$uuid</string></dict>
</dict>
</plist>
EOF
without_signing_inputs xcodebuild -exportArchive -archivePath "$build/Keynod.xcarchive" -exportPath "$build/export" \
  -exportOptionsPlist "$build/ExportOptions.plist" > /dev/null
app="$build/export/Keynod.app"

step "Checking the signature and entitlements"
codesign --verify --strict --deep "$app"
details="$(codesign -dv --verbose=4 "$app" 2>&1)"
grep -q "^Authority=Developer ID Application: .*($KEYNOD_TEAM_ID)$" <<< "$details" || die "not signed with Developer ID for $KEYNOD_TEAM_ID"
grep -q "^TeamIdentifier=$KEYNOD_TEAM_ID$" <<< "$details" || die "wrong TeamIdentifier"
grep -Eq "^CodeDirectory .*flags=.*runtime" <<< "$details" || die "hardened runtime is off"
grep -q "^Timestamp=" <<< "$details" || die "no secure timestamp"
[ -f "$app/Contents/embedded.provisionprofile" ] || die "no embedded provisioning profile"
codesign -d --entitlements - --xml "$app" > "$work/entitlements.plist" 2> /dev/null
entitlement() { /usr/libexec/PlistBuddy -c "Print :$1" "$work/entitlements.plist" 2> /dev/null; }
[ "$(entitlement com.apple.application-identifier)" = "$expected" ] || die "application-identifier isn't $expected"
[ "$(entitlement keychain-access-groups:0)" = "$expected" ] || die "keychain-access-groups doesn't hold $expected"
if entitlement com.apple.security.get-task-allow > /dev/null; then die "the app is debuggable (get-task-allow)"; fi
if entitlement com.apple.developer.icloud-services > /dev/null; then die "the Mac-only release must not carry iCloud entitlements"; fi
grep "^Authority=Developer ID Application" <<< "$details"
actual_archs="$(/usr/bin/lipo -archs "$app/Contents/MacOS/Keynod")"
if $updater; then
  [ "$actual_archs" = arm64 ] || die "updater host must be native thin arm64 after export"
  step "Staging the arm64 updater candidate"
  # Configuration contains public trust metadata only. The signed host's exact
  # exported entitlements are authoritative, not the config author's assertion.
  without_signing_inputs python3 - "$VERQOD_PUBLIC_CONFIG" "$work/entitlements.plist" <<'CHECK'
import plistlib,sys
with open(sys.argv[1],"rb") as f: c=plistlib.load(f)
with open(sys.argv[2],"rb") as f: signed=plistlib.load(f)
if c.get("HostEntitlements")!=signed:
    raise SystemExit("compiled and exported host entitlements differ")
CHECK
  mkdir -p "$build/updater"
  without_signing_inputs python3 "$src/scripts/stage-verqod.py" stage --production --host "$app" \
    --helper "$build/helper-dd/Build/Products/Release/VerqodHelper.app" \
    --output "$build/updater/Keynod.app" --config "$VERQOD_PUBLIC_CONFIG"
  app="$build/updater/Keynod.app"
  helper="$app/Contents/Helpers/VerqodHelper.app"
  helper_id="$KEYNOD_BUNDLE_PREFIX.verqod.helper"
  helper_group="$KEYNOD_TEAM_ID.$helper_id"
  # The helper has a separate Developer ID provisioning profile, and may
  # never share the host's DPK vault group.
  security cms -D -i "$DEVELOPER_ID_HELPER_PROFILE" > "$work/helper-profile.plist" 2>/dev/null \
    || die "invalid helper profile"
  without_signing_inputs python3 - "$work/helper-profile.plist" "$work/helper-entitlements.plist" "$KEYNOD_TEAM_ID" "$helper_group" <<'HELPER'
import plistlib,sys
with open(sys.argv[1],"rb") as f: profile=plistlib.load(f)
team,group=sys.argv[3:]
e=profile.get("Entitlements",{})
if profile.get("ProvisionsAllDevices") is not True or profile.get("TeamIdentifier")!=[team]:
    raise SystemExit("not Developer ID helper profile")
if e.get("com.apple.application-identifier")!=group or group not in e.get("keychain-access-groups",[]):
    raise SystemExit("incorrect helper profile scope")
with open(sys.argv[2],"wb") as f:
    plistlib.dump({"com.apple.application-identifier":group,"com.apple.developer.team-identifier":team,
                   "keychain-access-groups":[group]},f)
HELPER
  cp "$DEVELOPER_ID_HELPER_PROFILE" "$helper/Contents/embedded.provisionprofile"
  chmod 644 "$helper/Contents/embedded.provisionprofile"
  codesign --force --sign "$identity" --keychain "$keychain" --timestamp --options runtime \
    --entitlements "$work/helper-entitlements.plist" "$helper"
  without_signing_inputs python3 "$src/scripts/stage-verqod.py" seal-pin "$app"
  # Do not use --deep signing: the already-signed helper must retain its own
  # identity, entitlements and exact final CDHash sealed into the outer plist.
  codesign --force --sign "$identity" --keychain "$keychain" --timestamp --options runtime \
    --entitlements "$work/entitlements.plist" "$app"
  without_signing_inputs python3 "$src/scripts/stage-verqod.py" verify "$app"
else
  [[ "$actual_archs" == *arm64* && "$actual_archs" == *x86_64* ]] || die "manual DMG must retain arm64 and Intel compatibility"
fi

step "Notarizing the app"
ditto -c -k --keepParent "$app" "$build/Keynod.zip"
without_developer_id_inputs "$src/scripts/notarize.sh" "$build/Keynod.zip" "$app"
/usr/bin/syspolicy_check distribution "$app"
/usr/sbin/spctl --assess --type execute "$app"
dmg_name="Keynod-$version.dmg"
if $updater; then
  # Recheck the exact final app after archive export, nested signing and
  # notarization. Produce an immutable local candidate, not a published feed.
  without_signing_inputs python3 "$src/scripts/stage-verqod.py" verify "$app"
  archive="$build/Keynod-arm64-$version.aar"
  without_signing_inputs python3 "$src/scripts/stage-verqod.py" archive "$app" "$archive"
  dmg_name="Keynod-$version-arm64.dmg"
fi

step "Building, signing and notarizing the DMG"
dmg="$build/$dmg_name"
mkdir -p "$build/dmg"
ditto "$app" "$build/dmg/Keynod.app"
if $updater; then
  # The thin recovery DMG and immutable AAR must install the same signed,
  # notarized app, including the pinned helper/config and exact file bytes.
  without_signing_inputs python3 "$src/scripts/stage-verqod.py" compare-distribution "$app" "$build/dmg/Keynod.app"
fi
ln -s /Applications "$build/dmg/Applications"
hdiutil create -quiet -volname "Keynod $version" -srcfolder "$build/dmg" -fs HFS+ -format UDZO -ov "$dmg"
codesign --sign "$identity" --keychain "$keychain" --timestamp "$dmg"
without_developer_id_inputs "$src/scripts/notarize.sh" "$dmg" "$dmg"
spctl --assess --type open --context context:primary-signature "$dmg"

mkdir -p "$out"
cp "$dmg" "$out/"
(cd "$out" && shasum -a 256 "$dmg_name" > "$dmg_name.sha256")
step "Built $out/$dmg_name"
cat "$out/$dmg_name.sha256"
if $updater; then
  cp "$archive" "$out/"
  archive_name="$(basename "$archive")"
  (cd "$out" && shasum -a 256 "$archive_name" > "$archive_name.sha256")
  echo "Local updater candidate only. Signed manifest, root authorization, and production recovery QA are separate release gates. Nothing uploaded."
fi

# --- Draft release (never published here) -------------------------------------------------------
if $upload; then
  step "Attaching to the draft release $tag"
  repo="$(without_signing_inputs gh repo view "$origin" --json nameWithOwner --jq .nameWithOwner)"
  [ "$repo" = "OnurrUgur/keynod" ] || die "unexpected draft destination"
  files=("$out/Keynod-$version.dmg" "$out/Keynod-$version.dmg.sha256")
  if draft="$(without_signing_inputs gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft 2> /dev/null)"; then
    [ "$draft" = true ] || die "release $tag is published; its files aren't replaced. Make a new version tag."
    without_signing_inputs gh release upload "$tag" "${files[@]}" --repo "$repo" --clobber
  else
    sed -e "s/@VERSION@/$version/g" -e "s|@REPO@|$repo|g" "$src/docs/release-notes.md" > "$work/notes.md"
    without_signing_inputs gh release create "$tag" "${files[@]}" --repo "$repo" --draft --verify-tag \
      --title "Keynod $version" --notes-file "$work/notes.md" --generate-notes
  fi
  echo "Draft ready: read it on GitHub, then publish it there."
fi
