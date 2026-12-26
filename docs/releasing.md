# Releasing Kite

A release is built by `.github/workflows/release.yml` when a tag like `v0.1.0` is pushed, and by
nothing else. It builds the Linux packages, the Windows installer, the macOS package and the Android APK from the tagged
commit, writes checksums and SBOMs, attests and signs every file, and leaves a **draft** GitHub
release. Nobody
uploads anything by hand, and the release is not public until you press Publish.

## One-time setup

### The Android signing key

The APK must always be signed with the same key, or phones will refuse to update the app. The key
lives in a file that is never committed (`*.jks` is in `.gitignore`) and in four GitHub secrets.
You need a JDK for `keytool`.

1. Make the keystore. Use a long random password and keep it in your password manager.

   ```
   keytool -genkeypair -v -keystore kite-release.jks -alias kite -keyalg RSA -keysize 4096 -validity 10000
   ```

   `keytool` asks for the keystore password, some details about you (they go into the certificate and
   can be left mostly blank), and a key password: press Enter to use the same one.

2. Back up `kite-release.jks` and the password somewhere safe and offline. If you lose either, you
   can never ship an update that installed copies accept.

3. Turn the keystore into one line of text:

   ```
   base64 -w0 kite-release.jks                                                           # Linux
   base64 -i kite-release.jks                                                            # macOS
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("kite-release.jks"))                # Windows PowerShell
   ```

4. Make the protected environment the key lives in. On GitHub: Settings, Environments, New
   environment, named `release`. Then in it:
   - Deployment branches and tags: Selected branches and tags, and add the tag rule `v*`.
   - Required reviewers: yourself. A tag run then waits for your approval before it can use the key.
   - Environment secrets, added by hand (not repository secrets):

     | Secret | Value |
     |--------|-------|
     | `KITE_KEYSTORE_B64` | the line from step 3 |
     | `KITE_KEYSTORE_PASSWORD` | the keystore password |
     | `KITE_KEY_ALIAS` | `kite` (the `-alias` you gave) |
     | `KITE_KEY_PASSWORD` | the key password (the same as the keystore password if you pressed Enter) |

5. Delete the base64 text and keep `kite-release.jks` only in your backup.

### Who may tag

The workflow runs from the files of the tag that started it, so anyone who can push a tag could run
a changed copy of it. The environment above keeps the key out of reach of that; also limit who can
make release tags: Settings, Rules, Rulesets, New tag ruleset, target `v*`, restrict creations,
updates and deletions, and let only the repository admin bypass it.

### What the workflow does with the key

Only the `sign-apk` job sees the four secrets. It runs for tags only, installs nothing and does not
check out the code. It writes the keystore to a temporary file, signs the APK built by an earlier job
with `apksigner`, and deletes the file. It never prints a secret, and it stops with a message that
names the secret when one is missing or the keystore, password or alias does not match.

## Cutting a release

1. In one pull request, set the new version in `Cargo.toml` (`[workspace.package] version`), run
   `cargo update --workspace` so `Cargo.lock` follows, and set `versionName` (the same text) and
   `versionCode` in `apps/android/app/build.gradle.kts`. The code is `MAJOR*1000000 + MINOR*10000 +
   PATCH*100 + R`, where R is the release candidate number, or 99 for the release itself: `0.1.0-rc.1`
   is 10001, `0.1.0` is 10099 and `0.1.1-rc.1` is 10101, so the number only goes up. Bring the version in
   README's Install and Status and in `ROADMAP.md` along. Merge it.
2. Tag the merge commit on `main` and push the tag:

   ```
   git checkout main && git pull
   git tag -a v0.1.0 -m "Kite 0.1.0"
   git push origin v0.1.0
   ```

   The workflow refuses a tag that does not match both versions, that is not on `main`, or that is not
   `vMAJOR.MINOR.PATCH` with an optional `-suffix`. A suffix (`v0.2.0-rc.1`) makes a pre-release.
3. Approve the `release` environment when GitHub asks, and wait for the Release workflow. If it
   fails, nothing was published: fix the cause, delete the tag (`git push origin :refs/tags/v0.1.0`,
   `git tag -d v0.1.0`) and tag again.
4. Open the draft under Releases, read the notes (they list the `feat`, `fix` and `perf` commits since
   the last tag), install the APK and a package once, and press Publish. The container image of the version,
   and `latest`, follow from there.

## The Windows installer

The `windows` job builds `kite-VERSION-x86_64.msi` with `scripts/build-msi.ps1` (WiX 3.14.1, checked
against a SHA-256 in the script, Wintun, checked by `scripts/fetch-wintun.ps1`, and Google's adb,
checked by `scripts/fetch-adb.ps1`: update its version and SHA-256 there when platform-tools
move on). It is not signed
yet, so Windows shows an unknown publisher warning, see [windows.md](windows.md); like every other file
it gets a checksum, an attestation and a Sigstore bundle. Windows Installer versions have three
numbers, so the third is `PATCH*100 + R`, with R the release candidate number or 99 for the release
(the Android `versionCode` rule): `0.1.0-rc.1` installs as 0.1.1, `0.1.0` as 0.1.99, and an
installer upgrades over an older one. CI installs the MSI on a Windows runner, runs the TUN test
against the installed service and uninstalls it (`scripts/msi-test.ps1`).

## The macOS package

The `macos` job builds `Kite-VERSION.pkg` with `scripts/build-macos.sh` (Apple silicon and Intel, joined
with `lipo`) and `scripts/package-macos.sh` (`pkgbuild` and `productbuild`). It is not signed or
notarized, so macOS warns about it, see [macos.md](macos.md); the programs inside are ad-hoc signed so
they run on Apple silicon. Like every other file it gets a checksum, an attestation and a Sigstore
bundle. CI installs the package on a macOS runner, checks the daemon and uninstalls it with its own
script (`scripts/test-pkg-macos.sh`).

## Trying it first

- **Without a tag:** Actions, Release, Run workflow (it appears once the workflow is on `main`). It
  builds, attests and signs the Sigstore bundles the same way, keeps the files as the `release-files`
  artifact and makes no release. A run without a tag never sees the signing key, so its APK is
  `kite-VERSION-unsigned.apk` and the log says so.
- **A release candidate:** set the version to `0.1.0-rc.1` as in step 1 above and tag `v0.1.0-rc.1`.
  The draft is marked pre-release. Check it as below, then delete it
  (`gh release delete v0.1.0-rc.1 --cleanup-tag`) and do it again for `0.1.0`.

## What a release holds

| File | What it is |
|------|------------|
| `kite_VERSION_amd64.deb` | Debian 12 and Ubuntu 22.04 or newer: command, desktop app, daemon, tray |
| `Kite-VERSION-x86_64.AppImage` | Desktop app and command, without the daemon |
| `kite-VERSION-x86_64-linux.tar.gz` | The `kite` command alone, for any x86-64 Linux with a glibc as new as Ubuntu 22.04's |
| `Kite-VERSION.pkg` | macOS 12 or newer, Apple silicon and Intel: command, desktop app, daemon, menu bar icon (unsigned, see [macos.md](macos.md)) |
| `kite-VERSION-x86_64.msi` | Windows 10 and 11: command, service, desktop app (not signed yet, see [windows.md](windows.md)) |
| `kite-VERSION.apk` | The phone app, signed with the release key |
| `kite-cli.cdx.json`, `kite-desktop.cdx.json`, `kite-ffi.cdx.json` | CycloneDX SBOMs of the Rust programs |
| `SHA256SUMS` | SHA-256 of every file above |
| `kite-VERSION.intoto.jsonl` | The SLSA build provenance (an in-toto statement in a Sigstore bundle) for every file above |
| `FILE.sigstore.json` | A Sigstore bundle for each of those files, the provenance included |

The same provenance is also stored as a GitHub attestation. `SHA256SUMS` does not list the
provenance or the `.sigstore.json` files: they are made from the digests in `SHA256SUMS`, so they
cannot be in it, and each is signed itself.

## Checking a download

```
gh release download v0.1.0-rc.1 --repo heidari-dev/kite
sha256sum -c SHA256SUMS
gh attestation verify kite_0.1.0-rc.1_amd64.deb --repo heidari-dev/kite
cosign verify-blob --bundle kite_0.1.0-rc.1_amd64.deb.sigstore.json \
  --certificate-identity-regexp '^https://github.com/heidari-dev/kite/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com kite_0.1.0-rc.1_amd64.deb
apksigner verify --print-certs kite-0.1.0-rc.1.apk
```

The provenance file checks the same files without asking GitHub which attestations exist, so it
works from a copy of the release kept offline:

```
gh attestation verify kite_0.1.0-rc.1_amd64.deb --repo heidari-dev/kite \
  --bundle kite-0.1.0-rc.1.intoto.jsonl \
  --signer-workflow heidari-dev/kite/.github/workflows/release.yml --source-ref refs/tags/v0.1.0-rc.1
```

It exits with 0 and prints nothing when the file is part of that release and was built by
`release.yml` from that tag, and fails for any other file.

(Downloading a draft needs a GitHub account with access to the repository; a published release does
not.) The APK's certificate digest must be the same in every release; it is the SHA-256 line
`apksigner` prints, and the workflow log shows it too.
