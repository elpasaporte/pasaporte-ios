import Foundation

/// Bringing the OpenPGP secret key to the phone: the person exports it on the
/// desktop (`gpg --armor --export-secret-keys <fingerprint>`), opens the file
/// in Pasaporte and types its passphrase once. The key is unlocked here and
/// kept unlocked in the Keychain behind biometry, so later reads need a face
/// or a finger, never the passphrase.
public enum KeyImport {
    public struct Result: Sendable, Equatable {
        public let fingerprint: String
        /// Whether the store's root `.gpg-id` names this key. When it does
        /// not, entries may be encrypted for other keys only.
        public let isRecipient: Bool
    }

    public static func run(
        exported: Data, passphrase: Data, crypto: any EntryCrypto, storage: any KeyStorage, store: URL
    ) throws -> Result {
        let key = try crypto.unlock(exported, passphrase: passphrase)
        let fingerprint = try crypto.fingerprint(of: key.bytes)
        try storage.save(key.bytes, in: .openPGP)
        let ids = (try? Recipients.ids(for: "", in: store)) ?? []
        return Result(
            fingerprint: fingerprint,
            isRecipient: ids.contains { id in
                let id = id.uppercased()
                return id == fingerprint
                    || (id.count >= 16 && fingerprint.hasSuffix(id.replacingOccurrences(of: "0X", with: "")))
            })
    }
}
