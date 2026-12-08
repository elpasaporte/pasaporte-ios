import Foundation
import PasaporteCore
import Synchronization

@testable import PasaporteMobile

struct FakeFailure: Error, Equatable {
    let message: String
}

/// OpenPGP in plain text, for tests: a public key is `pub:<name>`, a secret
/// key `sec:<name>` (exported with passphrase `p`), and an entry encrypted for
/// alice and bob is `fake-pgp`, `alice,bob` and the text, one per line. An
/// entry decrypts only with the secret key of one of its recipients.
struct FakeCrypto: EntryCrypto {
    static let header = "fake-pgp"

    func unlock(_ exported: Data, passphrase: Data) throws -> SecretKey {
        guard String(decoding: passphrase, as: UTF8.self) == "p" else { throw FakeFailure(message: "bad passphrase") }
        return SecretKey(exported)
    }

    func fingerprint(of key: Data) throws -> String {
        String(String(decoding: key, as: UTF8.self).split(separator: ":").last ?? "").uppercased()
    }

    func decrypt(_ message: Data, with key: SecretKey) throws -> Data {
        let parts = String(decoding: message, as: UTF8.self).split(
            separator: "\n", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == Self.header else { throw FakeFailure(message: "not an entry") }
        let name = String(decoding: key.bytes, as: UTF8.self).replacingOccurrences(of: "sec:", with: "")
        guard parts[1].split(separator: ",").contains(Substring(name)) else {
            throw FakeFailure(message: "not a recipient")
        }
        return Data(parts[2].utf8)
    }

    func encrypt(_ plaintext: Data, for recipients: [Data]) throws -> Data {
        let names = recipients.map { String(decoding: $0, as: UTF8.self).replacingOccurrences(of: "pub:", with: "") }
        return Data((Self.header + "\n" + names.joined(separator: ",") + "\n").utf8) + plaintext
    }

    static func entry(_ text: String, for names: [String] = ["alice"]) -> Data {
        Data((header + "\n" + names.joined(separator: ",") + "\n" + text).utf8)
    }
}

/// git for tests: it records what was published, and refuses or fails
/// publishes on request.
final class FakeSync: StoreSync {
    struct State {
        var pulls = 0
        var published: [(path: String, message: String)] = []
        var rejections = 0
        var failure: SyncError?
        /// Run on every pull: the remote moving on, in a test.
        var onPull: (@Sendable () -> Void)?
    }

    let state = Mutex(State())

    func clone(into store: URL) throws(SyncError) {}

    func pull(_ store: URL) throws(SyncError) {
        let onPull = state.withLock { state in
            state.pulls += 1
            return state.onPull
        }
        onPull?()
    }

    func publish(_ store: URL, path: String, message: String) throws(SyncError) {
        let failure: SyncError? = state.withLock { state in
            if state.rejections > 0 {
                state.rejections -= 1
                return .rejected("push rejected")
            }
            if let failure = state.failure { return failure }
            state.published.append((path, message))
            return nil
        }
        if let failure { throw failure }
    }

    func resetToRemote(_ store: URL) throws(SyncError) {}

    var pulls: Int { state.withLock(\.pulls) }
    var published: [(path: String, message: String)] { state.withLock(\.published) }
}

final class InMemoryKeyStorage: KeyStorage {
    let slots = Mutex<[KeySlot: Data]>([:])

    func save(_ data: Data, in slot: KeySlot) throws { slots.withLock { $0[slot] = data } }

    func load(_ slot: KeySlot, reason: String) throws -> Data {
        guard let data = slots.withLock({ $0[slot] }) else { throw KeyStorageError.missing(slot) }
        return data
    }

    func remove(_ slot: KeySlot) throws { _ = slots.withLock { $0.removeValue(forKey: slot) } }

    func contains(_ slot: KeySlot) -> Bool { slots.withLock { $0[slot] != nil } }
}

/// A throwaway store in a temporary folder, encrypted with `FakeCrypto`:
/// no key, no GPG, nothing real.
struct TempStore {
    let root: URL
    let sync = FakeSync()
    let vault: MobileVault

    static let alice = SecretKey(Data("sec:alice".utf8))

    init() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "pasaporte-\(UUID().uuidString)")
        root = folder.appending(path: "store")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        vault = MobileVault(
            store: PasswordStore(root: root), crypto: FakeCrypto(), sync: sync,
            lock: StoreLock(url: folder.appending(path: "store.lock")),
            trust: RecipientTrust(url: folder.appending(path: "trusted-recipients.json")))
    }

    func remove() {
        try? FileManager.default.removeItem(at: root.deletingLastPathComponent())
    }

    func put(_ name: String, _ text: String, for names: [String] = ["alice"]) throws {
        try write(name + ".gpg", FakeCrypto.entry(text, for: names))
    }

    func write(_ path: String, _ data: Data) throws {
        let url = root.appending(path: path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url)
    }

    /// A `.gpg-id` in [folder] naming [ids], and their exported public keys,
    /// trusted as a clone would trust them.
    func recipients(_ ids: [String], in folder: String = "", exported: [String]? = nil) throws {
        let prefix = folder.isEmpty ? "" : folder + "/"
        try write(prefix + ".gpg-id", Data((ids.joined(separator: "\n") + "\n").utf8))
        for id in exported ?? ids {
            try write(".public-keys/" + id, Data("pub:\(id)".utf8))
        }
        try vault.trust.accept(RecipientTrust.fingerprints(in: root, crypto: FakeCrypto()).sorted())
    }

    func text(_ name: String, key: SecretKey = alice) throws -> String? {
        guard let data = try? Data(contentsOf: root.appending(path: name + ".gpg")) else { return nil }
        return String(decoding: try FakeCrypto().decrypt(data, with: key), as: UTF8.self)
    }

    func exists(_ name: String) -> Bool {
        FileManager.default.fileExists(atPath: root.appending(path: name + ".gpg").path)
    }
}
