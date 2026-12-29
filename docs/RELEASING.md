# Releasing Keynod

A release is built and signed on the maintainer's Mac by [`scripts/release.sh`](../scripts/release.sh), not in GitHub Actions. The Developer ID certificate and the notarization key are never stored in GitHub or CI: they sit in a secret manager that asks for Touch ID each time, and exist on disk only while the script runs.

**Why not sign in CI?** Signing in GitHub Actions puts an exportable certificate in GitHub secrets. Whoever controls the maintainer's GitHub session or token (including any tool or AI agent on that machine using `gh`) could tag a commit, approve the run and copy the certificate, then sign anything as the maintainer. Keeping the certificate behind Touch ID means every signature needs the maintainer in person, the same rule Keynod applies to your secrets.

## What the script does

`scripts/release.sh <tag> [--upload]` (manual universal DMG; see the separate [Verqod preview candidate](#verqod-update-candidate)):

1. Refuses unless the tag is on GitHub and on `main`, and `project.yml`'s `CFBundleShortVersionString` matches it.
2. Clones exactly that tag from GitHub into a private temporary folder, resolves the exact public Verqod source lock and generates the Xcode project there (before any secret is loaded). Local changes and ignored files cannot enter either checkout.
3. Loads the Developer ID certificate into a temporary keychain with a random password, and the Developer ID profile into Xcode's profile folder, for this run only.
4. Archives and exports `Keynod.app` (Release, Developer ID, hardened runtime, secure timestamp), then checks the signature: Developer ID for the team, `application-identifier` and `keychain-access-groups` = `<TEAM>.<prefix>.app`, not debuggable, no iCloud entitlements.
5. Notarizes and staples the app, builds `Keynod-<version>.dmg` (with an Applications link), signs, notarizes and staples it, and checks both with `spctl`.
6. Writes the DMG and its SHA-256 to `build/release/`. With `--upload`, attaches both to a **draft** GitHub release for the tag (notes from [`release-notes.md`](release-notes.md) plus GitHub's change list). It never publishes.
7. On exit, success or not, removes the temporary keychain, the profile it added, and the clone, and restores the keychain search list.

## Why the release is Mac only

The release is built with `Keynod/KeynodMac.entitlements`: the Vault, Touch ID, the `keynod` command, Key Catcher and `keynod import` / `keynod.toml` all work. iPhone approvals, and the Claude Code hooks that go to the iPhone, don't.

CloudKit containers belong to one Apple Developer team, and the Mac app and the iPhone app pair through the same container. People build the iPhone app themselves under their own team, so its container is theirs; a Mac app signed with the maintainer's team can't reach it. A release with the iCloud entitlements would pair only with an iPhone app the maintainer signs and ships (TestFlight or the App Store).

So: download the DMG for the Mac features; build both apps from source (README → Install, then iPhone Face ID Approvals) for iPhone approvals. If an official iPhone app ships one day, switch the script to `Keynod/Keynod.entitlements`, set `KEYNOD_ICLOUD_CONTAINER`, enable iCloud with that container on the App ID, and make a new Developer ID profile.

A Keynod someone built with their own team keeps its secrets in that team's keychain group, which the release can't read. Moving over: **Export Vault…** in the old build, quit it, rename `~/Library/Application Support/Keynod` to `Keynod-old`, install the release, **Import Vault…**. The release notes say this.

## One-time setup

You need the Account Holder role in a paid Apple Developer Program membership (only it can create Developer ID certificates), Xcode, XcodeGen, Python 3, `jq` and the GitHub CLI.

1. **App ID:** `<prefix>.app` (for example `dev.keynod.app`) on developer.apple.com → Identifiers.
2. **Developer ID Application certificate:** developer.apple.com → Certificates → **+** → Developer ID Application, from a CSR whose private key you generate yourself. Pack key and certificate into a `.p12` with a long random password.
3. **Developer ID profile:** Profiles → **+** → Distribution → Developer ID → Mac → the App ID → the certificate.
4. **App Store Connect API key for notarization:** App Store Connect → Users and Access → Integrations → Team Keys → **+**, access **Developer** (the lowest role that can notarize), used for nothing else.
5. Store the `.p12`, its password, the profile and the `.p8` in a secret manager that asks for Touch ID per use (Keynod itself, or another), then delete every other copy. Don't put them in GitHub secrets, CI, or plain files.

## Making a release

1. Merge a pull request that sets `CFBundleShortVersionString` (and bumps `CFBundleVersion`) for all application targets, including the separate helper, in `project.yml`.
2. Read what changed since the last release (`git log --oneline v<previous>..main`, and the diff for anything touching `Keynod/`). The signature says the maintainer vouches for this code.
3. Tag `main` and push the tag:

   ```bash
   git switch main && git pull
   git tag -a v0.2.0 -m "Keynod 0.2.0" && git push origin v0.2.0
   ```

4. Run the script through your secret manager, so each secret is handed over only after Touch ID. With Keynod:

   ```bash
   keynod run \
     --file DEVELOPER_ID_P12="Keynod release/P12" \
     --env DEVELOPER_ID_P12_PASSWORD="Keynod release/P12 Password" \
     --file DEVELOPER_ID_PROFILE="Keynod release/Profile" \
     --file ASC_KEY_PATH="Keynod notarization/Private Key" \
     -- env ASC_API_KEY_ID=XXXXXXXXXX ASC_API_ISSUER_ID=00000000-0000-0000-0000-000000000000 \
            KEYNOD_TEAM_ID=ABCDE12345 KEYNOD_BUNDLE_PREFIX=com.example.keynod \
            scripts/release.sh v0.2.0 --upload
   ```

   Read the approval before you touch the sensor: it names `scripts/release.sh` and the tag.

5. Open **Releases** on GitHub: a draft `Keynod 0.2.0` holds the DMG, its SHA-256, the install notes and the merged pull requests. Read it and publish. Published releases are immutable.

## What protects a release

- The certificate and the notarization key never leave the maintainer's Mac and secret manager; each run needs Touch ID.
- The build comes from a fresh clone of a public tag that is on `main`, not from the working copy.
- Only repository admins can create, move or delete `v*` tags (tag ruleset), and published releases are immutable.
- Each DMG has a SHA-256 next to it, and `spctl` shows it is notarized and signed with the maintainer's Developer ID.
- If the certificate or the API key is ever in doubt: revoke it at Apple first (Certificates, or Users and Access → Integrations), then make new ones. Revoking the certificate also stops already-downloaded copies from launching on Macs that check online.

## Verqod source resolution

[Verqod](https://github.com/OnurrUgur/verqod) is the open-source Swift update library behind the in-app update preview. `scripts/verqod-source.lock.json` pins its public repository, exact commit and tree; no floating branch is accepted. From a clean Keynod checkout:

```bash
python3 scripts/resolve-verqod.py --locked
make test
```

The resolver creates a sibling `Verqod` checkout at the pinned commit and tree, verifies it is a clean standalone Git checkout, and refuses to change an existing mismatched or dirty directory. For work on both projects, `make project` accepts an editable sibling, but that is not a reproducible release build.

Verqod is compiled on the Mac that signs releases, so the commit and tree pin is what protects a release from an unreviewed change. To move to a newer Verqod version, read the full diff first, then update the commit and tree in the lock file in a pull request of its own.

## Verqod update candidate

**Not released.** Keynod's existing signed universal Mac DMG remains the supported manual install/update path. The first planned automatic update payload is native thin arm64 only. Intel users keep a manual universal DMG; do not claim universal auto-update compatibility.

The preview contains a separately scoped helper app at `Contents/Helpers/VerqodHelper.app` in the staged candidate. Signed official packaging is distinct from ordinary local development builds. The `--updater` option in the release script constructs a local candidate only, and requires the public lock. It is deliberately incompatible with `--upload`.

Additional release prerequisites, after explicit authorization:

- A separate Developer ID provisioning profile for the helper identifier `<prefix>.verqod.helper`, with its own DPK group `<TEAM>.<prefix>.verqod.helper`. Pass its file through the secret manager as `DEVELOPER_ID_HELPER_PROFILE`; the helper never uses the vault group.
- A reviewed **public trust configuration** plist supplied as `VERQOD_PUBLIC_CONFIG`, containing only the root *public* key, compiled bundle identities/versions, exact allowed host signing entitlements, separate explicit mutable `MetadataOrigin` and its redirect-free authorization and manifest URLs, monotonic minimum epoch/sequence/build, immutable official GitHub release base, asset prefix `Keynod-arm64-` and redirect host `release-assets.githubusercontent.com`. The script checks this against the exported host and the helper's actual identities. Do not place private root/signing keys in this plist. No example production key/feed is supplied.
- A real initial checkpoint provisioning protocol, recovery/rollback smoke tests using actual signed product-layout fixtures, and approved release metadata. A missing or inaccessible protected checkpoint must not reset it; the candidate is not authorized until the signed root authorization, manifest, asset and actual runtime have passed review.

The updater flow:

1. Export the native thin arm64 host at the exact pinned source; build the helper separately (unsigned).
2. Stage both bundles without symlinks/hard links, using the exact configuration and separate bundle identifiers. Check the archive caps (1,024 entries, 64 MiB per file and expanded total, 64 MiB signed archive).
3. Embed and validate the helper's distinct provisioning profile. Sign the helper first with the Developer ID and its own exact entitlements; verify its final architecture, signature, profile and CDHash. Record that CDHash in the host plist, then sign the outer host without re-signing the helper.
4. Verify the final host and helper signatures, native architecture, distinct DPK groups and exact profiles/entitlements, hardening, timestamps and signed CDHash pin after export. Notarize, staple and reverify. Match runtime distribution checks with `syspolicy_check distribution` and the exact Gatekeeper `source=Notarized Developer ID` result. Build a local arm64 recovery DMG and raw AAR payload from the same signed app; compare the extracted archive and DMG source copy's exact file paths, bytes, modes, signatures and stapled ticket. Nothing is uploaded.
5. Only a later separately authorized production release process may sign/publish the release manifest and root authorization. There is no public automatic updater distribution or first-use provisioning guarantee from staging alone.

Use the credential-free packaging regression tests for development:

```bash
python3 .github/scripts/test-verqod-packaging.py
bash -n scripts/release.sh
```

CI also builds the actual native arm64 host and separate helper unsigned, stages them with a synthetic public configuration, checks a raw AAR roundtrip and requires the actual Verqod parser's `PackagingArchiveTests` (exact same AAR and staged app for entry paths, bytes and modes, including malformed extra/trailing fields). The smoke refuses an unsigned helper pin via `scripts/check-verqod-preview.py --require-locked`. It cleans only its own disposable synthetic staging/test directory; it never removes real app recovery state or signed transaction evidence. A separate unsigned generic build checks Intel plus arm64 compatibility for the manual DMG.

These tests compile a tiny synthetic native executable, exercise exact source pinning and unsigned bundle staging, verify refusal of malformed configuration, dirty sources and unsigned pin/verification. They do not submit notarizations, sign production code, update the live app, publish manifests or test a real vault.


## Mutable signed metadata feed

GitHub Releases are the **immutable binary distribution**: the exact versioned arm64 AAR (for example `Keynod-arm64-<version>.aar`) and recovery DMG must not be replaced in place. The manifest is signed and valid for at most **30 days**. Storing it forever on an immutable release asset would eventually strand users on older builds. Do not weaken expiry or replay protection.

The automatic updater must compile a **separate, stable mutable HTTPS metadata origin** in both signed host/helper configurations, for example the deliberately reserved synthetic preview below. No real production feed has been provisioned; this is a placeholder for local tests only. The production stage rejects reserved test domains.

```json
{
  "MetadataOrigin": "https://metadata.example.invalid",
  "AuthorizationURL": "https://metadata.example.invalid/keynod/stable/authorization.json",
  "ManifestURL": "https://metadata.example.invalid/keynod/stable/manifest.json",
  "ReleaseBase": "https://github.com/OnurrUgur/keynod/releases/download/",
  "AssetPrefix": "Keynod-arm64-",
  "AssetRedirectHosts": ["release-assets.githubusercontent.com"]
}
```

Both exact metadata URLs must be on the compiled HTTPS origin, use canonical paths in the same stable directory, and must never redirect (no authentication headers, cookies or user data). The AAR URL is independently bound to the signed manifest and its immutable version/build, byte count and SHA-256; only exact authorized GitHub release/CDN behavior is permitted for binary downloads. The human manual download link is neither metadata nor asset authority. No DNS, hosting provider or feed endpoint is approved or created here.

### Safe renewal process

- Refresh the signed manifest well before expiry (suggest a 14–21 day operating interval and alert 7 days before expiry). For the same release, retain the identical product/channel/version/build/minimum OS, immutable AAR URL, size and SHA-256. Issue a **new strictly higher sequence** and later issue time within the active root authorization; the new expiry must remain within 30 days and the root grant expiry. A same-sequence changed payload is replay-invalid. Clients with the same installed version/build remain current; older eligible clients receive the same verified payload.
- A root-authorized online signing grant lasts at most **90 days**. Its epoch and exact signed payload are immutable within that epoch. Renew/rotate with a new higher epoch and a sequence range whose lower bound is above the prior grant's entire maximum; never reset the protected checkpoint or reinterpret an old same-epoch grant. Keep the offline root private and online signing key scoped, separate from the Apple signing certificate/vault.
- Maintain an authenticated release ledger of the actual previous signed grant and manifest, their digest/epoch/sequence and immutable asset SHA. Never rely on an unsigned plan or a filename as authority. Independently verify the signed old evidence and new pair under the actual library policy and active protected floor. Test stale manifest rejection after day 30, refreshed higher sequence same asset acceptance, and replay rejection.
- Only an authorized operator may sign exact canonical payloads and publish the two small **signed envelopes** to the reviewed stable metadata directory. Publish them as a coordinated pair (e.g. atomic immutable snapshot-directory switch at the origin); a client fetching one before and one after the switch may see mismatched epochs and must fail closed and try a later check, not install unverified data. Use an appropriate short cache policy so valid renewals reach clients before expiry. Do not upload unsigned plan payloads.
- Verify the actual deployed HTTPS endpoints (no redirects), content type/byte caps, signatures and exact AAR digest; monitor expiry and coherent publication. If data is expired, inaccessible, mismatched or replayed, the automatic path is unavailable; do not weaken policy. Keep the official signed manual recovery workflow available. Deploying and monitoring the real feed are separate release tasks, not implemented by preview tools.

### Retain exact historical signed evidence for interrupted first setup

Before changing the stable pair, archive the original signed envelopes byte-for-byte in an immutable, separately retained history. A suitable proposed producer-side layout (not a deployed endpoint) is:

```text
history/keynod/stable/epoch/<epoch>/authorization-<authorization-payload-sha256>.json
history/keynod/stable/epoch/<epoch>/manifest-<sequence>-<manifest-payload-sha256>.json
```

The digests in these filenames are SHA-256 of the canonical **signed payload** bytes, not the outer envelope. Record the original envelope digests as well and verify both from the trusted release ledger. Retain metadata across renewal/rotation; an offline Mac can still have an interrupted first-use checkpoint referring to an older exact grant. These are public signed evidence, not signing secrets. Never overwrite archived bytes, purge still-needed grants, replace the current stable feed with an old grant, or edit a user's local `~/Library/Application Support/Verqod/<host-bundle-id>/Anchor/checkpoint.json` or protected Keychain state.

On an interrupted first setup, Keynod's explicit **Resume Initial Setup** action asks the sealed helper to verify the historical root signature and match the exact existing protected epoch, authorization digest and initial sequence range before fresh macOS authentication. The current client retrieves the authorization from the compiled stable URL only; if that grant has rotated, it rejects the mismatch and preserves state. A supported historical-evidence retrieval/import flow is not yet available in the Keynod UI. Maintainers must retain the exact archived signed grant so a later independently reviewed recovery flow can supply those original bytes to the library's explicit `resumeProvisioning` operation, with the required helper verification and authentication. Do not treat archive availability itself as a recovery mechanism: the Resume Initial Setup action must reject a mismatched grant and must not reset history. Separately, the explicit **Repair protected state** action is already wired to the library’s `repairEvidence` operation with the current signed authorization and manifest. A coordinator regression test verifies that missing disk evidence with an intact previously advanced protected checkpoint can advance to a valid higher root-authorized epoch/sequence, and rejects replay of the older evidence. This is not a reset or a substitute for the exact historical-grant resume operation; it does not demonstrate every interrupted first-use case, nor a signed integrated Keynod UI/helper recovery. Use the repair operation only where the protected state supports it, and retain evidence/contact maintainers when it cannot be verified. The signed end-to-end recovery remains a production release gate.

### Credential-free local planning

Run the hermetic tests (no network, signer, private keys or live app):

```bash
python3 .github/scripts/test-verqod-feed-plan.py
```

The planner computes canonical unsigned payloads using an explicit public configuration, reviewed **public unsigned grant draft**, exact local AAR and explicit Unix issue/expiry times. It refuses existing output, wrong filename/digest, wrong origin, stale/non-increasing sequence, overlong validity or an out-of-scope root grant. Example form for an approved source-only candidate:

```bash
python3 scripts/plan-verqod-feed.py \
  --config /path/to/public-preview-config.plist \
  --authorization-payload /path/to/unsigned-public-grant-draft.json \
  --asset /path/to/Keynod-arm64-0.5.0.aar \
  --version 0.5.0 --build 5 --minimum-os 14.0.0 \
  --sequence 10 --issued-at 1900000000 --expires-at 1901814400 \
  --output /path/to/new-unsigned-preview
```

Use actual planned timestamps and allowed sequence only after review. For a refresh of an existing release add `--previous-plan /path/to/prior/UNSIGNED-refresh-plan.json` and supply a later issue time/higher sequence. The planner checks immutable release fields and grant evolution against that previous **unsigned** plan. It is not an authenticated ledger, produces only `UNSIGNED-*` private local files, and has no signing/upload/deployment functionality. A production signer must independently authenticate the previous and new evidence and retain the real monotonic published state. There is no approved production endpoint or signing workflow from this preview alone.

## Thin recovery DMG versus manual universal DMG

The regular universal DMG intentionally carries no production updater configuration/helper authority. It is the manual fallback for unsupported automatic replacement and Intel users. It is **not** evidence for clearing a protected interrupted-update marker.

A future official native arm64 recovery DMG must be signed/notarized and contain the exact same installed app version/build and pinned helper/config as its immutable AAR. The local-only `--updater` packaging path builds that separate recovery candidate and compares the DMG's app source with the AAR's signed app. Production publication remains gated until actual installation, exact signed current-feed evidence and explicitly authenticated recovery are tested. When a marker requires recovery, use the documented official recovery artifact and the application's explicit recovery operation once it is available; never delete, reset or repair the protected marker by hand. If the correct signed artifact/feed cannot be obtained, retain recovery state and seek the maintainer's support.
