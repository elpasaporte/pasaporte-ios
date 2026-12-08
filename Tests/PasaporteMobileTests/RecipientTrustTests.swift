import Foundation
import PasaporteCore
import Testing

@testable import PasaporteMobile

private let request = RegistrationRequest(
    rpId: "example.com", userName: "alice", userDisplayName: "alice", userHandle: Data("alice".utf8),
    supportedAlgorithms: [-7], excluded: [], verified: true, verificationRequired: true)

struct RecipientTrustTests {
    @Test func theFingerprintsCoverEveryGpgIdOutsideGit() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.write(".gpg-id", Data("alice\n".utf8))
        try store.write("team/.gpg-id", Data("alice\nbob\ncarol\n".utf8))
        try store.write(".git/.gpg-id", Data("mallory\n".utf8))
        for id in ["alice", "bob", "mallory"] {
            try store.write(".public-keys/" + id, Data("pub:\(id)".utf8))
        }
        // carol has no key: a write for her fails before it encrypts.
        #expect(RecipientTrust.fingerprints(in: store.root, crypto: FakeCrypto()) == ["ALICE", "BOB"])
    }

    @Test func aRecipientAddedAfterTheCloneIsRefusedUntilAccepted() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice"])
        try store.write(".gpg-id", Data("alice\nmallory\n".utf8))
        try store.write(".public-keys/mallory", Data("pub:mallory".utf8))
        #expect(throws: MobileVault.Failure.newRecipients(["MALLORY"])) {
            try store.vault.register(request, key: TempStore.alice)
        }
        #expect(!store.exists("passkeys/example.com/alice"))
        #expect(store.sync.published.isEmpty)

        try store.vault.trust.accept(["MALLORY"])
        _ = try store.vault.register(request, key: TempStore.alice)
        #expect(store.sync.published.count == 1)
    }

    @Test func aKeySwappedUnderAKnownIdIsRefused() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice", "bob"])
        try store.write(".public-keys/bob", Data("pub:mallory".utf8))
        #expect(throws: MobileVault.Failure.newRecipients(["MALLORY"])) {
            try store.vault.register(request, key: TempStore.alice)
        }
    }

    @Test func aRemovedRecipientNeedsNoApproval() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["alice", "bob"])
        try store.write(".gpg-id", Data("alice\n".utf8))
        let result = try store.vault.register(request, key: TempStore.alice)
        let raw = try String(contentsOf: store.root.appending(path: result.record + ".gpg"), encoding: .utf8)
        #expect(raw.hasPrefix("fake-pgp\nalice\n"))
    }

    @Test func withNothingRecordedNoRecipientIsTrusted() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.write(".gpg-id", Data("alice\n".utf8))
        try store.write(".public-keys/alice", Data("pub:alice".utf8))
        #expect(try store.vault.trust.trusted() == nil)
        #expect(throws: MobileVault.Failure.newRecipients(["ALICE"])) {
            try store.vault.register(request, key: TempStore.alice)
        }
    }

    @Test func recordReplacesAndAcceptAdds() throws {
        let store = try TempStore()
        defer { store.remove() }
        let trust = store.vault.trust
        try trust.record(["ALICE", "BOB"])
        try trust.record(["ALICE"])
        try trust.accept(["CAROL"])
        #expect(try trust.trusted() == ["ALICE", "CAROL"])
        #expect(try trust.untrusted(["BOB", "ALICE", "DAVE"]) == ["BOB", "DAVE"])
    }
}
