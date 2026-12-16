# pasaporte-ios: Spanish for "passport", on the iPhone

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

pasaporte-ios gives Safari and every iPhone app the passwords and passkeys of a [gopass](https://github.com/gopasspw/gopass) password store, through an AutoFill credential provider extension. It is one of the [elpasaporte](https://github.com/elpasaporte) tools, which bring one gopass store to every device: [pasaporte-mac](https://github.com/elpasaporte/pasaporte-mac) is the Mac app it shares its core with, and [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) the Android client.

The phone keeps a git clone of the store and decrypts entries itself with OpenPGP. Your secret key stays in the Keychain, and every read asks for Face ID or Touch ID. [docs/design.md](docs/design.md) explains the design, the writes, the libraries and the open work.

## Status

**The app has never been built or run.** There is no release yet.

Two parts build and pass their tests on a Mac with only the command line tools: the Swift package `PasaporteMobile` (the vault, the recipients, the identity list and the key storage, 41 tests) and the Go bridge (OpenPGP and git, with tests that also check against a real `gpg`). The app (`App/`), the AutoFill extension (`Extension/`) and `project.yml` are written but need Xcode. Only `Shared/`, the Swift side of the bridge, is type-checked without it. The app also cannot build for iOS until pasaporte-mac's `PasaporteCore` compiles for iOS (see [Open work](docs/design.md#open-work)).

## Install

There is no release to install. The only way today is to build the app from source with Xcode (see [Build](#build)) and sign it with your own team.

You need a paid Apple Developer Program account. The AutoFill credential provider entitlement, the app group and the shared keychain group need a team that can sign them. A free account cannot install the extension.

## Use

1. Enter the store's SSH URL, the commit author, and the server's `known_hosts` lines (for GitHub, the keys it publishes in its documentation), then save.
2. Import the SSH key (an unencrypted OpenSSH key with write access to the store) and the OpenPGP secret key with its passphrase.
3. Clone, then refresh the AutoFill list. The clone trusts the store's recipients as they are; check their fingerprints with their owners.
4. Turn Pasaporte on in Settings > General > AutoFill & Passwords.

## Build

The package and the bridge need the command line tools, Go, [just](https://github.com/casey/just), swift-format and golangci-lint:

```bash
just ci
```

The app needs Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen). Set your Apple team ID first; the keychain access group is built from it:

```bash
export PASAPORTE_TEAM_ID=ABCDE12345
just app
```

[docs/design.md](docs/design.md#build-in-detail) says what each recipe does and where `PasaporteCore` comes from.

## License

MIT, see [LICENSE](LICENSE).
