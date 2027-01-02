# pasaporte-ios

<p align="center">
  <img src=".github/assets/banner.webp" alt="pasaporte-ios: a panda holds a phone that shows a face, a passport and a key" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/pasaporte-ios/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/pasaporte-ios/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/pasaporte-ios/blob/main/Package.swift"><img src="https://img.shields.io/badge/Swift_and_Go-iOS-0891b2?style=flat-square" alt="swift"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Pasaporte* is Spanish for "passport". pasaporte-ios gives Safari and every iPhone app the passwords and passkeys of your [gopass](https://github.com/gopasspw/gopass) password store, through iOS AutoFill.

- 🔑 **Passwords and passkeys** in Safari and in every app that supports AutoFill.
- 😀 **Face ID or Touch ID** each time something is read.
- 📱 **No server of ours**: the phone keeps its own git clone of the store, and decrypts on the phone.
- 🔒 **Your secret key stays in the Keychain.**

It is part of [El Pasaporte](https://github.com/elpasaporte), a family of tools around one gopass store. It shares its core with [pasaporte-mac](https://github.com/elpasaporte/pasaporte-mac), and [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) is the Android app.

> [!WARNING]
> **Nobody has run the app on an iPhone yet**, and there is no release. GitHub Actions builds the app and its extension for the simulator, and the vault, the OpenPGP code and the git code have tests that pass. Face ID in the extension and the AutoFill flows are not tested. Use it only if you want to help to try it.

## 🚀 Build and install

You need Xcode, Go, [just](https://github.com/casey/just), [XcodeGen](https://github.com/yonaskolb/XcodeGen), and a **paid** Apple Developer Program account: a free one cannot sign the AutoFill extension.

Set your Apple team ID first, because the keychain access group is built from it:

```bash
export PASAPORTE_TEAM_ID=ABCDE12345
just app
```

## 📲 Set it up

1. Enter the store's SSH URL, the commit author, and the server's `known_hosts` lines (for GitHub, the keys it publishes in its documentation), then save.
2. Import the SSH key (an unencrypted OpenSSH key with write access to the store) and the OpenPGP secret key with its passphrase.
3. Clone, then refresh the AutoFill list. The clone trusts the store's recipients as they are; check their fingerprints with their owners.
4. Turn Pasaporte on in Settings > General > AutoFill & Passwords.

## 🛠️ Development

The package and the Go bridge need the command line tools, Go, just, swift-format and golangci-lint, without Xcode:

```bash
just ci
```

[docs/design.md](docs/design.md) explains the design, the writes, the libraries and the open work.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
