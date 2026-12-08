import AuthenticationServices
import PasaporteMobile

/// The system's list of credential identities: what Safari and other apps
/// offer before the extension is asked for a secret. It holds names, users
/// and passkey IDs, never a password or a key.
enum IdentityStore {
    struct Disabled: LocalizedError {
        var errorDescription: String? {
            "Pasaporte is off in Settings > General > AutoFill & Passwords."
        }
    }

    static func replace(with list: IdentityList) async throws {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { throw Disabled() }
        let passwords: [any ASCredentialIdentity] = list.passwords.map {
            ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: $0.service, type: .domain),
                user: $0.user, recordIdentifier: $0.record)
        }
        try await store.replaceCredentialIdentities(passwords + list.passkeys.map(identity))
    }

    /// Adds one passkey the extension just made, without touching the rest.
    static func add(_ passkey: IdentityList.Passkey) async throws {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { throw Disabled() }
        try await store.saveCredentialIdentities([identity(passkey)])
    }

    private static func identity(_ passkey: IdentityList.Passkey) -> any ASCredentialIdentity {
        ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: passkey.rpId, userName: passkey.userName, credentialID: passkey.credentialID,
            userHandle: passkey.userHandle, recordIdentifier: passkey.record)
    }
}
