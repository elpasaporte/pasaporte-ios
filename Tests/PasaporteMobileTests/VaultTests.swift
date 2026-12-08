import CryptoKit
import Foundation
import PasaporteCore
import Synchronization
import Testing

@testable import PasaporteMobile

/// A passkey line as gopass writes it; a counting one when [signCount] is set.
private func passkeyLine(rpId: String = "example.com", user: String = "alice", signCount: Int = 0) throws -> String {
    let passkey = try Passkey.create(
        rpId: rpId, userHandle: Data(user.utf8), userName: user, userDisplayName: user, algorithm: .es256)
    let json = passkey.encode().replacingOccurrences(of: "\"signCount\":0", with: "\"signCount\":\(signCount)")
    return "passkey: " + json
}

private func assertion(
    _ rpId: String = "example.com", allowed: [Data] = [], verified: Bool = true
) -> AssertionRequest {
    AssertionRequest(
        rpId: rpId, clientDataHash: Data(SHA256.hash(data: Data("client data".utf8))), allowed: allowed,
        verified: verified, verificationRequired: true)
}

private func registration(_ rpId: String = "example.com", user: String = "alice", excluded: [Data] = [])
    -> RegistrationRequest
{
    RegistrationRequest(
        rpId: rpId, userName: user, userDisplayName: user, userHandle: Data(user.utf8), supportedAlgorithms: [-7],
        excluded: excluded, verified: true, verificationRequired: true)
}

struct VaultTests {
    @Test func aPasswordIsTheFirstLine() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.put("web/example.com/alice", "hunter2\nuser: alice\n")
        #expect(try store.vault.password(for: "web/example.com/alice", key: TempStore.alice) == "hunter2")
        #expect(throws: MobileVault.Failure.notFound("web/example.com/bob")) {
            try store.vault.password(for: "web/example.com/bob", key: TempStore.alice)
        }
    }

    @Test func anEntryForSomeoneElseDoesNotDecrypt() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.put("team/example.com/bob", "secret\n", for: ["bob"])
        #expect(throws: MobileVault.Failure.self) {
            try store.vault.password(for: "team/example.com/bob", key: TempStore.alice)
        }
    }

    @Test func candidatesComeFromNamesWithoutDecrypting() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.write("web/github.com/alice.gpg", Data("not even ciphertext".utf8))
        try store.write("passkeys/github.com/alice.gpg", Data())
        let found = store.vault.candidates(for: [.web("https://www.github.com/login")])
        #expect(found == [IdentityList.Password(service: "github.com", user: "alice", record: "web/github.com/alice")])
    }

    @Test func identitiesListPasskeysOnlyWithTheKey() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.put("web/example.com/alice", "hunter2\n")
        try store.put("passkeys/example.com/alice", "\n" + (try passkeyLine()) + "\n")
        try store.put("passkeys/broken.example/bob", "\npasskey: {not json}\n")
        let names = store.vault.identities(key: nil)
        #expect(names.passwords.map(\.record) == ["web/example.com/alice"])
        #expect(names.passkeys.isEmpty)
        let all = store.vault.identities(key: TempStore.alice)
        #expect(all.passkeys.map(\.record) == ["passkeys/example.com/alice"])
        #expect(all.passkeys.first?.userName == "alice")
        #expect(all.errors.count == 1)
    }

    @Test func aSyncedPasskeySignsWithoutAWrite() throws {
        let store = try TempStore()
        defer { store.remove() }
        let line = try passkeyLine()
        try store.put("passkeys/example.com/alice", "\n" + line + "\n")
        let request = assertion()
        let result = try store.vault.assert(request, key: TempStore.alice)
        #expect(result.userName == "alice")
        #expect(store.sync.published.isEmpty)

        let passkey = try Passkey.decode(String(line.dropFirst("passkey: ".count)))
        let publicKey = try P256.Signing.PublicKey(derRepresentation: passkey.key.publicKeyDER())
        let signature = try P256.Signing.ECDSASignature(derRepresentation: result.signature)
        #expect(publicKey.isValidSignature(signature, for: result.authenticatorData + request.clientDataHash))
    }

    @Test func aCountingPasskeyIsAdvancedAndPushedBeforeItSigns() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        try store.put("passkeys/example.com/alice", "\n" + (try passkeyLine(signCount: 5)) + "\n")
        let result = try store.vault.assert(assertion(), key: TempStore.alice)
        // rpIdHash (32), flags (1), then the counter, big-endian.
        #expect(Array(result.authenticatorData[33..<37]) == [0, 0, 0, 6])
        #expect(try store.text("passkeys/example.com/alice")?.contains("\"signCount\":6") == true)
        #expect(store.sync.published.map(\.message) == ["Save secret: passkeys/example.com/alice"])
    }

    @Test func aCountingPasskeyThatCannotBePushedDoesNotSign() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        let text = "\n" + (try passkeyLine(signCount: 5)) + "\n"
        try store.put("passkeys/example.com/alice", text)
        store.sync.state.withLock { $0.failure = .failed("offline") }
        #expect(throws: MobileVault.Failure.sync(.failed("offline"))) {
            try store.vault.assert(assertion(), key: TempStore.alice)
        }
        #expect(try store.text("passkeys/example.com/alice") == text)
    }

    @Test func noAllowedPasskeyIsAnError() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.put("passkeys/example.com/alice", "\n" + (try passkeyLine()) + "\n")
        #expect(throws: MobileVault.Failure.noPasskey("example.com")) {
            try store.vault.assert(assertion(allowed: [Data([9])]), key: TempStore.alice)
        }
    }

    @Test func registeringAppendsEncryptsForEveryRecipientAndPushes() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice", "bob"])
        let result = try store.vault.register(registration(), key: TempStore.alice)
        #expect(result.record == "passkeys/example.com/alice")
        #expect(
            result.identity
                == IdentityList.Passkey(
                    rpId: "example.com", userName: "alice", credentialID: result.credentialID,
                    userHandle: Data("alice".utf8), record: result.record))
        let raw = try String(contentsOf: store.root.appending(path: "passkeys/example.com/alice.gpg"), encoding: .utf8)
        #expect(raw.hasPrefix("fake-pgp\nalice,bob\n"))
        let lines = PasskeyLines.read(try store.text("passkeys/example.com/alice") ?? "").lines
        #expect(lines.map(\.passkey.id) == [result.credentialID])
        #expect(store.sync.published.map(\.path) == ["passkeys/example.com/alice.gpg"])
        #expect(store.sync.published.map(\.message) == ["Save secret: passkeys/example.com/alice"])

        let second = try store.vault.register(registration(), key: TempStore.alice)
        #expect(PasskeyLines.read(try store.text(second.record) ?? "").lines.count == 2)
    }

    @Test func registeringRefusesAnAccountTheSiteExcludes() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        let first = try store.vault.register(registration(), key: TempStore.alice)
        #expect(throws: MobileVault.Failure.excluded) {
            try store.vault.register(registration(excluded: [first.credentialID]), key: TempStore.alice)
        }
    }

    @Test func aMissingRecipientKeyWritesNothing() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice", "bob"], exported: ["alice"])
        #expect(throws: MobileVault.Failure.recipients(.missingKeys(["bob"]))) {
            try store.vault.register(registration(), key: TempStore.alice)
        }
        #expect(!store.exists("passkeys/example.com/alice"))
        #expect(store.sync.published.isEmpty)
    }

    @Test func aRejectedPushIsMadeAgainOnTheNewestText() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        let desktop = try passkeyLine()
        store.sync.state.withLock { state in
            state.rejections = 1
            // The remote moved on: the desktop added a passkey of its own.
            state.onPull = { [store] in
                try? store.put("passkeys/example.com/alice", "\n" + desktop + "\n")
            }
        }
        let result = try store.vault.register(registration(), key: TempStore.alice)
        let ids = PasskeyLines.read(try store.text(result.record) ?? "").lines.map(\.passkey.id)
        #expect(ids.count == 2 && ids.last == result.credentialID)
        #expect(store.sync.pulls == 2)
        #expect(store.sync.published.count == 1)
    }

    @Test func aFailedPushPutsTheFileBack() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        store.sync.state.withLock { $0.rejections = 2 }
        #expect(throws: MobileVault.Failure.sync(.rejected("push rejected"))) {
            try store.vault.register(registration(), key: TempStore.alice)
        }
        #expect(!store.exists("passkeys/example.com/alice"))
    }

    @Test func aYAMLEntryGetsNoPasskey() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        try store.put("passkeys/example.com/alice", "pw\n---\nuser: alice\n")
        #expect(throws: MobileVault.Failure.passkey("gopass keeps no passkeys in a YAML entry")) {
            try store.vault.register(registration(), key: TempStore.alice)
        }
        #expect(store.sync.published.isEmpty)
    }
}

struct LazySyncTests {
    struct NotSetUp: LocalizedError {
        var errorDescription: String? { "set up the store first" }
    }

    @Test func aPasswordIsReadWithoutBuildingTheSync() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        try store.put("web/example.com/alice", "hunter2\n")
        let builds = Mutex(0)
        let vault = MobileVault(
            store: store.vault.store, crypto: FakeCrypto(),
            sync: LazySync {
                builds.withLock { $0 += 1 }
                throw NotSetUp()
            }, lock: store.vault.lock, trust: store.vault.trust)
        #expect(try vault.password(for: "web/example.com/alice", key: TempStore.alice) == "hunter2")
        #expect(builds.withLock { $0 } == 0)
        #expect(throws: MobileVault.Failure.sync(.failed("set up the store first"))) {
            try vault.register(registration(), key: TempStore.alice)
        }
        #expect(builds.withLock { $0 } == 1)
    }

    @Test func theSyncIsBuiltOnce() throws {
        let store = try TempStore()
        defer { store.remove() }
        let builds = Mutex(0)
        let sync = LazySync {
            builds.withLock { $0 += 1 }
            return store.sync
        }
        try sync.pull(store.root)
        try sync.pull(store.root)
        #expect(builds.withLock { $0 } == 1)
        #expect(store.sync.pulls == 2)
    }
}
