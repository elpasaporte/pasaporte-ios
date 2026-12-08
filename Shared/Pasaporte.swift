import Foundation
import LocalAuthentication
import PasaporteCore
import PasaporteMobile

/// What the app and the AutoFill extension both build: the Keychain, the app
/// group's files and the vault over its clone.
enum Pasaporte {
    enum Failure: LocalizedError {
        case noAppGroup
        case notSetUp

        var errorDescription: String? {
            switch self {
            case .noAppGroup: "This build has no app group; it was signed without its entitlements."
            case .notSetUp: "Open Pasaporte and set up the store first."
            }
        }
    }

    /// `$(AppIdentifierPrefix)io.github.elpasaporte.pasaporte`, from Info.plist.
    static var storage: KeychainKeyStorage {
        KeychainKeyStorage(
            accessGroup: Bundle.main.object(forInfoDictionaryKey: "PasaporteKeychainGroup") as? String ?? "")
    }

    static func group() throws -> AppGroup {
        guard let group = AppGroup.shared() else { throw Failure.noAppGroup }
        return group
    }

    static func settings() throws -> MobileSettings {
        try MobileSettings.load(from: try group().settings)
    }

    /// The git side, with the SSH key; reading it needs no biometry.
    static func sync() throws -> GoSync {
        let group = try group()
        let settings = try settings()
        guard !settings.remote.isEmpty else { throw Failure.notSetUp }
        return GoSync(
            settings: settings, sshKey: try storage.load(.ssh, reason: ""), knownHosts: group.knownHosts)
    }

    /// The vault over the clone. Its git side is built on the first write, so
    /// filling a password needs neither the SSH key nor a remote.
    static func vault() throws -> MobileVault {
        let group = try group()
        return MobileVault(
            store: PasswordStore(root: group.store), crypto: GoCrypto(), sync: LazySync { try sync() },
            lock: StoreLock(url: group.lock), trust: RecipientTrust(url: group.trustedRecipients))
    }

    /// The fingerprints of the store's recipients that the phone has not trusted yet.
    static func newRecipients() throws -> [String] {
        let group = try group()
        return try RecipientTrust(url: group.trustedRecipients)
            .untrusted(RecipientTrust.fingerprints(in: group.store, crypto: GoCrypto()))
    }

    /// Trusts [fingerprints] once Face ID or Touch ID answers; throws when it does not.
    static func acceptRecipients(_ fingerprints: [String]) async throws {
        let reason = "encrypt your passkeys for \(fingerprints.count) new key(s) of the store"
        _ = try await LAContext().evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        try RecipientTrust(url: try group().trustedRecipients).accept(fingerprints)
    }

    /// The unlocked OpenPGP key; shows Face ID or Touch ID with [reason].
    static func key(reason: String) throws -> SecretKey {
        SecretKey(try storage.load(.openPGP, reason: reason))
    }
}
