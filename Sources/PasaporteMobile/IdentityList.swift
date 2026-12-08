import Foundation
import PasaporteCore

/// What the app gives the system's credential identity store, kept as a file
/// in the app group so that the extension and the next launch read it
/// without decrypting anything. It holds no password and no key.
public struct IdentityList: Codable, Sendable, Equatable {
    public var passwords: [IdentityList.Password]
    public var passkeys: [IdentityList.Passkey]
    /// Entries that could not be read, and why; the rest are still listed.
    public var errors: [String]

    public init(passwords: [IdentityList.Password] = [], passkeys: [IdentityList.Passkey] = [], errors: [String] = []) {
        self.passwords = passwords
        self.passkeys = passkeys
        self.errors = errors
    }

    /// The password identities of a store, from entry names alone: every
    /// entry filed under a folder named like a domain, except passkey
    /// entries. An alias is listed under its own domain too.
    public static func passwords(from items: [PasswordStore.Item]) -> [IdentityList.Password] {
        items.filter { !PasskeyNames.isPasskeyName($0.name) }.compactMap { item in
            CredentialMatcher.domain(of: item).map {
                IdentityList.Password(service: $0, user: CredentialMatcher.username(of: item), record: item.name)
            }
        }
    }

    /// The list in [url]; an empty one when the app has not written it yet.
    public static func load(from url: URL) throws -> IdentityList {
        guard FileManager.default.fileExists(atPath: url.path) else { return IdentityList() }
        return try JSONDecoder().decode(IdentityList.self, from: Data(contentsOf: url))
    }

    public func save(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try encoder.encode(self).write(to: url, options: .atomic)
    }

    /// Lists a passkey the phone just made, in place of any with its credential ID.
    public mutating func add(_ passkey: IdentityList.Passkey) {
        passkeys.removeAll { $0.credentialID == passkey.credentialID }
        passkeys.append(passkey)
    }

    /// Adds [passkey] to the list in [url], so that the extension offers it
    /// before the app refreshes the whole list. Hold the store's lock, as a
    /// refresh does, or a refresh that read the clone before the passkey was
    /// pushed overwrites it.
    public static func add(_ passkey: IdentityList.Passkey, to url: URL) throws {
        var list = try load(from: url)
        list.add(passkey)
        try list.save(to: url)
    }
}

extension IdentityList {
    /// A password the system may offer, from an entry's name alone.
    public struct Password: Codable, Sendable, Hashable {
        /// The domain the entry is filed under.
        public let service: String
        public let user: String
        /// The entry's name: what the extension decrypts when it is chosen.
        public let record: String

        public init(service: String, user: String, record: String) {
            self.service = service
            self.user = user
            self.record = record
        }
    }

    /// A passkey the system may offer: read from its line, so its entry was decrypted.
    public struct Passkey: Codable, Sendable, Hashable {
        public let rpId: String
        public let userName: String
        public let credentialID: Data
        public let userHandle: Data
        public let record: String

        public init(rpId: String, userName: String, credentialID: Data, userHandle: Data, record: String) {
            self.rpId = rpId
            self.userName = userName
            self.credentialID = credentialID
            self.userHandle = userHandle
            self.record = record
        }
    }
}
