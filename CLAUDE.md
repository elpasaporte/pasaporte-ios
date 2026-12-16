# CLAUDE.md

pasaporte-ios: an iPhone AutoFill credential provider for a gopass store. `docs/design.md` explains the design (a git clone in the app group, OpenPGP on the phone, the key in the Keychain behind biometry). Run `just ci` before you say a change is done.

## Rules that matter

- **Logic goes in `PasaporteMobile` with a test.** It is Foundation, Security and LocalAuthentication only. `App/`, `Extension/` and `Shared/` stay thin; only `Shared/` is type-checked without Xcode (`just typecheck`).
- **Do not change `PasaporteCore` here.** It is pasaporte-mac's; what iOS needs from it goes to that repository. Its names clash with ours (`VaultError`, `PasswordIdentity`): ours are nested (`MobileVault.Failure`, `IdentityList.Password`).
- **A write counts only once it is pushed.** `MobileVault.write` pulls, encrypts, publishes, and puts the file back on any failure; `Publish` in the bridge undoes the commit. Never keep a local commit the remote lacks: go-git cannot rebase, so the clone would diverge.
- **Never encrypt for fewer recipients than `.gpg-id` names.** `Recipients.publicKeys` throws `missingKeys`; do not add a fallback.
- **Encrypt only for trusted keys.** `MobileVault` checks every recipient's fingerprint against `RecipientTrust` before it encrypts and throws `newRecipients`; the clone records the trust, and only the app's Face ID-guarded "Accept" adds to it. Never trust a key on pull or reset.
- **Report UV only when the OpenPGP key came out of the Keychain in the same ceremony**: that read is the biometric check.
- **Passkeys stay gopass 1.17.6's format**, through `PasskeyLines` and `WebAuthn` from the core. Commit wording is `Save secret: <name>`, as in pasaporte-mac and pasaporte-android.
- **The bridge's API keeps to what gomobile binds** (strings, byte slices, errors, struct pointers). A constructor named `New<Type>` with no arguments becomes an Objective-C `init` that current SDKs reject; that is why `EmptyRecipients` has its name. Errors cross as text: `Rejected` and `Diverged` start their messages.
- **No test touches a real store or key.** Swift tests use `FakeCrypto`, `FakeSync` and `InMemoryKeyStorage`; Go tests make throwaway keys and repositories. `.gitignore` refuses `*.gpg`, `*.asc` and `.gpg-id`.

## Without Xcode

Only the command line tools are on Parham's Mac. `just typecheck` runs `go tool gobind` for the bridge's header and type-checks `Shared/` against it for macOS; `gomobile bind` and the app build need Xcode and run on CI. `Package.swift` names the swift-testing macro plugin when Xcode is absent, as pasaporte-mac's does.

## Public-repo hygiene

This repository is public; the store is private. Never commit a key, an entry, a real `.gpg-id`, a team ID, a remote URL, a known_hosts line of a private server, or output from a real store.
