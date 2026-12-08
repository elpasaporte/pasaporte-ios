import Foundation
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
            lock: StoreLock(url: group.lock))
    }

    /// The unlocked OpenPGP key; shows Face ID or Touch ID with [reason].
    static func key(reason: String) throws -> SecretKey {
        SecretKey(try storage.load(.openPGP, reason: reason))
    }
}
