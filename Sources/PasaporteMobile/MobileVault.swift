import Foundation
import PasaporteCore

/// A sign-in with a passkey, as the system wants it back.
public struct Assertion: Sendable, Equatable {
    public let credentialID: Data
    public let userHandle: Data
    public let userName: String
    public let authenticatorData: Data
    public let signature: Data
}

/// A new passkey, as the system wants it back, and the entry it went to.
public struct Registration: Sendable, Equatable {
    public let credentialID: Data
    public let attestationObject: Data
    public let record: String
    /// What the system's identity list and `identities.json` get for it.
    public let identity: IdentityList.Passkey
}

/// The store on the phone: the clone's names, decrypted with the key from the
/// Keychain, written back through git. pasaporte-mac's `Vault` does the same
/// through the gopass CLI; the passkey format, the matcher and the commit
/// wording are PasaporteCore's, shared by both.
public struct MobileVault: Sendable {
    public let store: PasswordStore
    public let crypto: any EntryCrypto
    public let sync: any StoreSync
    public let lock: StoreLock
    /// The recipients a write may encrypt for.
    public let trust: RecipientTrust

    /// How often a write is made again after the remote moved on under it.
    static let attempts = 2

    public init(
        store: PasswordStore, crypto: any EntryCrypto, sync: any StoreSync, lock: StoreLock, trust: RecipientTrust
    ) {
        self.store = store
        self.crypto = crypto
        self.sync = sync
        self.lock = lock
        self.trust = trust
    }

    /// Every identity for the system's list. Passwords come from names alone;
    /// passkeys need their entries decrypted, so only with [key].
    public func identities(key: SecretKey?) -> IdentityList {
        let items = store.items()
        var list = IdentityList(passwords: IdentityList.passwords(from: items))
        guard let key else { return list }
        for item in items where PasskeyNames.isPasskeyName(item.name) {
            do {
                let read = PasskeyLines.read(try text(item.name, key: key) ?? "")
                list.passkeys += read.lines.map { identity($0.passkey, record: item.name) }
                list.errors += read.errors.map { "\(item.name): \($0)" }
            } catch {
                list.errors.append("\(item.name): \(error)")
            }
        }
        return list
    }

    /// The passwords that may fill a sign-in for [targets], best first.
    public func candidates(for targets: [CredentialMatcher.Target]) -> [IdentityList.Password] {
        let items = store.items()
        var seen = Set<String>()
        return targets.flatMap { target in
            CredentialMatcher.find(items, target: target).compactMap { match -> IdentityList.Password? in
                guard seen.insert(match.item.name).inserted else { return nil }
                let service = CredentialMatcher.domain(of: match.item) ?? match.item.folder
                return IdentityList.Password(service: service, user: match.username, record: match.item.name)
            }
        }
    }

    /// The first line of [record], as `gopass show --password` prints it.
    public func password(for record: String, key: SecretKey) throws(MobileVault.Failure) -> String {
        guard let text = try text(record, key: key) else { throw .notFound(record) }
        return text.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
    }

    /// The passkeys stored for [rpId], decrypted to list them.
    public func passkeys(for rpId: String, key: SecretKey) throws(MobileVault.Failure) -> [IdentityList.Passkey] {
        var found: [IdentityList.Passkey] = []
        for item in PasskeyNames.names(for: rpId, in: store.items()) {
            found += PasskeyLines.read(try text(item.name, key: key) ?? "").lines
                .filter { $0.passkey.rpId == rpId }
                .map { identity($0.passkey, record: item.name) }
        }
        return found
    }

    /// Signs in with the newest allowed passkey for the request's RP ID. A
    /// counting passkey's counter is moved and pushed before it signs; when
    /// the push fails, nothing is signed.
    public func assert(_ request: AssertionRequest, key: SecretKey) throws(MobileVault.Failure) -> Assertion {
        for item in PasskeyNames.names(for: request.rpId, in: store.items()) {
            guard let text = try text(item.name, key: key),
                let line = WebAuthn.choose(PasskeyLines.read(text).lines, rpId: request.rpId, allowed: request.allowed)
            else { continue }
            var passkey = line.passkey
            if passkey.counting {
                passkey = try advance(passkey, in: item.name, key: key)
            }
            do {
                let assertion = try WebAuthn.assert(
                    passkey, clientDataHash: request.clientDataHash, verified: request.verified,
                    verificationRequired: request.verificationRequired)
                return Assertion(
                    credentialID: assertion.credentialID, userHandle: assertion.userHandle, userName: passkey.userName,
                    authenticatorData: assertion.authenticatorData, signature: assertion.signature)
            } catch {
                throw .passkey(error.message)
            }
        }
        throw .noPasskey(request.rpId)
    }

    /// Makes a passkey, appends it to `passkeys/<rp-id>/<account>` as gopass
    /// does, and pushes it. The site gets the passkey only once it is pushed.
    public func register(_ request: RegistrationRequest, key: SecretKey) throws(MobileVault.Failure) -> Registration {
        guard RpIds.canonical(request.rpId) == request.rpId else { throw .passkey("invalid RP ID \"\(request.rpId)\"") }
        if !request.excluded.isEmpty {
            for item in PasskeyNames.names(for: request.rpId, in: store.items()) {
                let passkeys = PasskeyLines.read(try text(item.name, key: key) ?? "").lines.map(\.passkey)
                if WebAuthn.isExcluded(request.excluded, passkeys) { throw .excluded }
            }
        }
        let registration: WebAuthn.Registration
        do {
            registration = try WebAuthn.register(
                rpId: request.rpId, userHandle: request.userHandle, userName: request.userName,
                userDisplayName: request.userDisplayName, supportedAlgorithms: request.supportedAlgorithms,
                verified: request.verified, verificationRequired: request.verificationRequired)
        } catch {
            throw .passkey(error.message)
        }
        let name = PasskeyNames.secretName(rpId: request.rpId, account: registration.passkey.accountName)
        try write(name, key: key) { old throws(MobileVault.Failure) in
            try Self.appending(registration.passkey, to: old ?? "")
        }
        return Registration(
            credentialID: registration.passkey.id, attestationObject: registration.attestationObject, record: name,
            identity: identity(registration.passkey, record: name))
    }

    /// The counting [passkey] of [name] one higher, pushed. The line is found
    /// again in the newest text, since the write pulls first.
    private func advance(_ passkey: Passkey, in name: String, key: SecretKey) throws(MobileVault.Failure) -> Passkey {
        var advanced = passkey
        try write(name, key: key) { old throws(MobileVault.Failure) in
            let text = old ?? ""
            guard let line = PasskeyLines.read(text).lines.first(where: { $0.passkey.id == passkey.id }) else {
                throw .noPasskey(passkey.rpId)
            }
            let (updated, next) = try Self.advancing(line, in: text)
            advanced = next
            return updated
        }
        return advanced
    }

    private static func appending(_ passkey: Passkey, to text: String) throws(MobileVault.Failure) -> String {
        do {
            return try PasskeyLines.append(text, passkey)
        } catch {
            throw .passkey(error.message)
        }
    }

    private static func advancing(_ line: PasskeyLines.Line, in text: String) throws(MobileVault.Failure) -> (
        String, Passkey
    ) {
        do {
            let next = try line.passkey.advanced()
            return (try PasskeyLines.replace(text, at: line.index, with: next), next)
        } catch {
            throw .passkey(error.message)
        }
    }

    /// Changes the entry [name] with [change] and pushes it, under the lock:
    /// pull, decrypt, change, encrypt for the folder's recipients, publish. A
    /// push the remote refused is made once more on the newest text; any
    /// other failure puts the file back and throws.
    private func write(
        _ name: String, key: SecretKey, change: (String?) throws(MobileVault.Failure) -> String
    ) throws(MobileVault.Failure) {
        do {
            try lock.withLock { try publishRetrying(name, key: key, change: change) }
        } catch let error as MobileVault.Failure {
            throw error
        } catch {
            throw .sync(.failed("\(error)"))
        }
    }

    private func publishRetrying(
        _ name: String, key: SecretKey, change: (String?) throws(MobileVault.Failure) -> String
    ) throws(MobileVault.Failure) {
        for attempt in 1...Self.attempts {
            do {
                try publish(name, key: key, change: change)
                return
            } catch {
                guard case .sync(.rejected) = error, attempt < Self.attempts else { throw error }
            }
        }
    }

    private func publish(
        _ name: String, key: SecretKey, change: (String?) throws(MobileVault.Failure) -> String
    ) throws(MobileVault.Failure) {
        do {
            try sync.pull(store.root)
        } catch {
            throw .sync(error)
        }
        let updated = try change(try text(name, key: key))
        let recipients: [Data]
        do {
            recipients = try Recipients.publicKeys(for: name, in: store.root)
        } catch {
            throw .recipients(error)
        }
        try checkTrust(recipients)
        let ciphertext: Data
        do {
            ciphertext = try crypto.encrypt(Data(updated.utf8), for: recipients)
        } catch {
            throw .crypto("\(error)")
        }
        let file = url(of: name)
        let previous = try? Data(contentsOf: file)
        do {
            try FileManager.default.createDirectory(
                at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try ciphertext.write(to: file, options: .atomic)
            try sync.publish(store.root, path: name + PasswordStore.fileExtension, message: "Save secret: \(name)")
        } catch {
            restore(file, previous)
            throw (error as? SyncError).map(MobileVault.Failure.sync) ?? .sync(.failed("\(error)"))
        }
    }

    /// Throws, naming them, when any of [recipients] was not trusted on
    /// clone nor accepted since.
    private func checkTrust(_ recipients: [Data]) throws(MobileVault.Failure) {
        let new: [String]
        do {
            new = try trust.untrusted(recipients.map { try crypto.fingerprint(of: $0) })
        } catch {
            throw .crypto("read the recipients' fingerprints: \(error)")
        }
        guard new.isEmpty else { throw .newRecipients(new) }
    }

    private func restore(_ file: URL, _ previous: Data?) {
        if let previous {
            try? previous.write(to: file, options: .atomic)
        } else {
            try? FileManager.default.removeItem(at: file)
        }
    }

    /// The decrypted text of [name]; nil when there is no such entry.
    private func text(_ name: String, key: SecretKey) throws(MobileVault.Failure) -> String? {
        guard let message = try? Data(contentsOf: url(of: name)) else { return nil }
        do {
            return String(decoding: try crypto.decrypt(message, with: key), as: UTF8.self)
        } catch {
            throw .crypto("\(name): \(error)")
        }
    }

    private func url(of name: String) -> URL {
        store.root.appending(path: name + PasswordStore.fileExtension)
    }

    private func identity(_ passkey: Passkey, record: String) -> IdentityList.Passkey {
        IdentityList.Passkey(
            rpId: passkey.rpId, userName: passkey.label, credentialID: passkey.id, userHandle: passkey.userHandle,
            record: record)
    }
}

extension MobileVault {
    public enum Failure: Error, Equatable, CustomStringConvertible {
        /// The site already has a passkey of this store for the account.
        case excluded
        /// No stored passkey answers the request.
        case noPasskey(String)
        case notFound(String)
        case passkey(String)
        case crypto(String)
        case recipients(Recipients.Failure)
        /// Fingerprints of recipients that the store names but the phone has
        /// not trusted: nothing is written for them until the app accepts them.
        case newRecipients([String])
        case sync(SyncError)

        public var description: String {
            switch self {
            case .excluded: "a passkey for this account is already stored"
            case .noPasskey(let rpId): "no passkey for \(rpId) in the store"
            case .notFound(let name): "\(name) is not in the password store"
            case .passkey(let message), .crypto(let message): message
            case .recipients(let failure): failure.description
            case .newRecipients(let fingerprints):
                "the store now encrypts for keys this phone has not accepted: \(fingerprints.joined(separator: ", ")); "
                    + "open Pasaporte to check and accept them"
            case .sync(let failure): failure.description
            }
        }
    }
}
