import Bridge
import Foundation
import PasaporteMobile

/// OpenPGP over the Go bridge: GopenPGP, bound with gomobile as Bridge.xcframework.
struct GoCrypto: EntryCrypto {
    struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    func unlock(_ exported: Data, passphrase: Data) throws -> SecretKey {
        var error: NSError?
        let key = BridgeUnlockKey(exported, passphrase, &error)
        if let error { throw error }
        guard let key else { throw Failure(description: "the key could not be read") }
        return SecretKey(key)
    }

    func fingerprint(of key: Data) throws -> String {
        var error: NSError?
        let fingerprint = BridgeFingerprint(key, &error)
        if let error { throw error }
        return fingerprint
    }

    func decrypt(_ message: Data, with key: SecretKey) throws -> Data {
        var error: NSError?
        let plaintext = BridgeDecrypt(key.bytes, message, &error)
        if let error { throw error }
        return plaintext ?? Data()
    }

    func encrypt(_ plaintext: Data, for recipients: [Data]) throws -> Data {
        guard let list = BridgeEmptyRecipients() else { throw Failure(description: "the bridge is not loaded") }
        for key in recipients {
            try list.add(key)
        }
        return try list.encrypt(plaintext)
    }
}

/// git over the Go bridge: go-git, with the SSH key from the Keychain and the
/// server's key from the app group's known_hosts.
struct GoSync: StoreSync {
    let settings: MobileSettings
    let sshKey: Data
    let knownHosts: URL

    func clone(into store: URL) throws(SyncError) {
        var error: NSError?
        try check(BridgeClone(store.path, remote(), &error), error)
    }

    func pull(_ store: URL) throws(SyncError) {
        var error: NSError?
        try check(BridgePull(store.path, remote(), &error), error)
    }

    func publish(_ store: URL, path: String, message: String) throws(SyncError) {
        var error: NSError?
        let done = BridgePublish(
            store.path, remote(), path, message, settings.authorName, settings.authorEmail, &error)
        try check(done, error)
    }

    func resetToRemote(_ store: URL) throws(SyncError) {
        var error: NSError?
        try check(BridgeResetToRemote(store.path, remote(), &error), error)
    }

    /// A fresh remote per call: the bridge's objects are not Sendable.
    private func remote() -> BridgeRemote? {
        BridgeNewRemote(settings.remote, sshKey, knownHosts.path)
    }

    private func check(_ done: Bool, _ error: NSError?) throws(SyncError) {
        guard !done else { return }
        let message = error?.localizedDescription ?? "git failed"
        if message.hasPrefix(BridgeRejected) { throw .rejected(message) }
        if message.hasPrefix(BridgeDiverged) { throw .diverged(message) }
        throw .failed(message)
    }
}
