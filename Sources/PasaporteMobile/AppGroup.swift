import Foundation

/// The files the app and the AutoFill extension share, in the app group's
/// container. Nothing here is secret: the store is ciphertext, and the
/// identity list holds names, user names and passkey IDs. Keys are in the
/// Keychain (`KeychainKeyStorage`).
public struct AppGroup: Sendable {
    /// The app group, without the team prefix iOS does not use for it.
    public static let identifier = "group.io.github.elpasaporte.pasaporte"

    public let container: URL

    public init(container: URL) {
        self.container = container
    }

    /// The shared container, or nil when the app group entitlement is missing.
    public static func shared() -> AppGroup? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier).map(AppGroup.init)
    }

    /// The clone of the store.
    public var store: URL { container.appending(path: "store", directoryHint: .isDirectory) }
    /// The identities the AutoFill list was last filled with (`IdentityList`).
    public var identities: URL { container.appending(path: "identities.json") }
    /// The known_hosts lines of the remote's SSH server.
    public var knownHosts: URL { container.appending(path: "known_hosts") }
    public var settings: URL { container.appending(path: "settings.json") }
    /// The fingerprints of the recipients the phone may encrypt for (`RecipientTrust`).
    public var trustedRecipients: URL { container.appending(path: "trusted-recipients.json") }
    /// Held while the clone is read for a write or changed, and while the
    /// identity list is rebuilt or added to (`StoreLock`).
    public var lock: URL { container.appending(path: "store.lock") }
}

/// What the person set up: where the store lives and who commits.
public struct MobileSettings: Codable, Sendable, Equatable {
    /// The store's SSH URL, such as `git@github.com:owner/store.git`.
    public var remote: String
    /// The author of the phone's commits.
    public var authorName: String
    public var authorEmail: String

    public init(remote: String = "", authorName: String = "", authorEmail: String = "") {
        self.remote = remote
        self.authorName = authorName
        self.authorEmail = authorEmail
    }

    /// The settings in [url]; empty ones when there is no such file.
    public static func load(from url: URL) throws -> MobileSettings {
        guard FileManager.default.fileExists(atPath: url.path) else { return MobileSettings() }
        return try JSONDecoder().decode(MobileSettings.self, from: Data(contentsOf: url))
    }

    public func save(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(self).write(to: url, options: .atomic)
    }
}
