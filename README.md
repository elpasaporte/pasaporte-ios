# pasaporte-ios: Spanish for "passport", on the iPhone

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

pasaporte-ios gives Safari and every iPhone app the passwords and passkeys of a [gopass](https://github.com/gopasspw/gopass) password store, through an AutoFill credential provider extension. It is one of the [elpasaporte](https://github.com/elpasaporte) tools, which bring one gopass store to every device: [pasaporte-mac](https://github.com/elpasaporte/pasaporte-mac) is the Mac app it shares its core with, and [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) the Android client.

**Status: the app has never been built or run.** What is built and tested on a Mac with only the command line tools: the Swift package `PasaporteMobile` (the vault, the recipients, the identity list and the interfaces below, 41 tests) and the Go bridge (OpenPGP and git, with tests that also check against a real `gpg`). The app (`App/`), the AutoFill extension (`Extension/`) and `project.yml` are written but need Xcode; only `Shared/`, the Swift side of the bridge, is type-checked without it. The app also cannot build for iOS until pasaporte-mac's `PasaporteCore` compiles for iOS (see "Open work").

**You need a paid Apple Developer Program account.** The AutoFill credential provider entitlement, the app group and the shared keychain group need a team that can sign them; a free account cannot install the extension.

## How it works

On the Mac, gopass and `gpg-agent` do all the cryptography. An iPhone has neither, so this app does its own, in-process:

- **The store is a git clone** in the app group's container, shared by the app and the extension. The app clones and pulls over SSH. The clone is full, never shallow, and is only ever fast-forwarded.
- **Entries are decrypted on the phone** with OpenPGP, using the person's own secret key. The key is exported once on the desktop (`gpg --armor --export-secret-keys <fingerprint>`), opened in the app, and unlocked with its passphrase once. The unlocked key is kept in the Keychain with `kSecAccessControlBiometryCurrentSet` and `WhenPasscodeSetThisDeviceOnly`: every read asks for Face ID or Touch ID, it never leaves the device, and a new face or finger makes it unreadable, so the key is imported again.
- **The SSH key** is a second Keychain item, readable after the first unlock without biometry: the remote holds only ciphertext, and a pull needs no face.
- **The AutoFill extension reads names, not secrets, to show a list.** Password suggestions come from entry names alone (`web/github.com/alice` is `alice` at `github.com`), with pasaporte-mac's `CredentialMatcher`. Passkey suggestions come from `identities.json` in the app group, which the app rewrites when it refreshes the system's identity list; after the extension registers a passkey, it adds that passkey to `identities.json` and to the system's list, so the next sign-in offers it without a refresh. Only the chosen entry is decrypted, after Face ID.

Because the key comes out of the Keychain only after biometry, every passkey ceremony that gets as far as signing is user-verified.

## Writes

The phone writes only passkeys: a new passkey, or the counter of a counting passkey (`signCount > 0`). A write pulls, decrypts the entry, appends or replaces one `passkey:` line, encrypts for every recipient of the folder's `.gpg-id`, commits as `Save secret: <name>` and pushes. A write counts only once it is on the remote: when the push fails, the commit is undone and the file put back, so the site never gets a passkey the store does not hold, and the clone never diverges. A push the remote refused because it moved on is made once more on the newest text.

The phone has no GPG keyring, so recipients' public keys come from the store's `.public-keys/<id>`, which gopass exports. When one is missing, nothing is written: the phone never encrypts for fewer people than `.gpg-id` names.

Because those keys come from the store the phone pulls, whoever can push to the store could add a key of their own. The phone trusts on first use: the clone records the fingerprint of every recipient's key in the app group (`trusted-recipients.json`), and a write refuses any key that is not among them and names its fingerprint. The app lists such keys under "New recipients"; "Accept" asks for Face ID or Touch ID and then trusts them. A removed recipient needs no approval. A clone made before the phone kept fingerprints has none recorded, so the app lists every recipient once.

Passkeys stay byte-compatible with gopass 1.17.6: the format, the AAGUID, the flags and the counter rules are `PasaporteCore`'s, tested there against vectors that gopass's own code made.

## Libraries, and why

The OpenPGP and git code is Go, bound to Swift with [gomobile](https://pkg.go.dev/golang.org/x/mobile/cmd/gomobile) as `Bridge.xcframework` (`Bridge/`):

- **[GopenPGP](https://github.com/ProtonMail/gopenpgp) v3** (MIT, by Proton, on Proton's maintained fork of Go's OpenPGP) decrypts and encrypts. It reads the Curve25519 and RSA keys gpg makes, and [Pass for iOS](https://github.com/mssun/passforios) uses it for the same job. ObjectivePGP was rejected: its licence is free only for non-commercial use, and it has no elliptic-curve support, so it cannot read the keys gpg makes by default.
- **[go-git](https://github.com/go-git/go-git) v5** (Apache-2.0) clones, pulls, commits and pushes over SSH, with `golang.org/x/crypto/ssh` and a known_hosts check. The libgit2 wrappers were rejected: ObjectiveGit is archived, SwiftGit2 has had no release for years, and any libgit2 build for iOS needs libssh2 and OpenSSL cross-compiled beside it. go-git needs no C, shares one toolchain and one framework with GopenPGP, and its tests run on any machine.

The bridge's tests generate throwaway keys and repositories in temporary folders. `TestGnuPGInterop` checks both directions against the `gpg` on `PATH`, in a throwaway keyring, and skips when there is none.

## Layout

```text
Package.swift   PasaporteMobile: Foundation, Security, LocalAuthentication; depends on PasaporteCore
Sources/        the vault, recipients, identity list, key import, Keychain storage, store lock
Tests/          swift-testing, with stand-ins for OpenPGP, git and the Keychain
Bridge/         the Go module bound as Bridge.xcframework
Shared/         Swift for both targets: the bridge's EntryCrypto and StoreSync, the system's identity store, and the wiring
App/            the SwiftUI app: settings, key import, clone and pull, AutoFill list
Extension/      the AutoFill credential provider extension
project.yml     the XcodeGen project for App/ and Extension/
```

## Build

The package and the bridge need the command line tools, Go, [just](https://github.com/casey/just), swift-format and golangci-lint:

```bash
just ci
```

`just ci` checks the formatting and the Go lints, builds with warnings as errors, runs the Swift and Go tests, and type-checks `Shared/` against the bridge's generated Objective-C header. `PasaporteCore` comes from `../pasaporte-mac` when that checkout exists, else from GitHub at the commit that `Package.swift` and `project.yml` pin and `Package.resolved` records; `PASAPORTE_CORE_PATH` chooses another checkout, in a folder that must be named `pasaporte-mac`: SwiftPM names a local package after its folder, and `Package.swift` refers to the package by that name. SwiftPM deletes `Package.resolved` when it builds with a local core, so the justfile puts the file back after it. To move to a newer core, change the revision in both files and run `swift package resolve` without `PASAPORTE_CORE_PATH`.

The app needs Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen). Set your Apple team ID first; the keychain access group is built from it:

```bash
export PASAPORTE_TEAM_ID=ABCDE12345
just app
```

`just app` binds the bridge for the iPhone and the simulator, generates the project and builds for the simulator. CI on GitHub Actions does the same, unsigned.

## Setup on the phone

1. Enter the store's SSH URL, the commit author, and the server's `known_hosts` lines (for GitHub, the keys it publishes in its documentation), then save.
2. Import the SSH key (an unencrypted OpenSSH key with write access to the store) and the OpenPGP secret key with its passphrase.
3. Clone, then refresh the AutoFill list. The clone trusts the store's recipients as they are; check their fingerprints with their owners.
4. Turn Pasaporte on in Settings > General > AutoFill & Passwords.

## Open work

- `PasaporteCore` does not compile for iOS: `Gopass.swift` uses Foundation's `Process`, and `Package.swift` names only macOS. pasaporte-mac needs `.iOS(.v18)` in its platforms and its gopass runner, agent and `Vault` kept to macOS (`#if os(macOS)`) or moved to a target of their own. Until then the `app` job in CI is allowed to fail.
- Nothing here has run on a device: the bridge's size and memory inside the extension's limit, Face ID in the extension, and the AutoFill flows are untested.

## License

MIT, see [LICENSE](LICENSE).
