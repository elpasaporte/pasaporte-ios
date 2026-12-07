import Foundation
import Testing

@testable import PasaporteMobile

struct KeyImportTests {
    @Test func anImportedKeyIsKeptAndCheckedAgainstTheStore() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["ALICE"])
        let storage = InMemoryKeyStorage()
        let result = try KeyImport.run(
            exported: Data("sec:alice".utf8), passphrase: Data("p".utf8), crypto: FakeCrypto(), storage: storage,
            store: store.root)
        #expect(result == KeyImport.Result(fingerprint: "ALICE", isRecipient: true))
        #expect(try storage.load(.openPGP, reason: "test") == Data("sec:alice".utf8))
    }

    @Test func aKeyTheStoreDoesNotNameIsSaidSo() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["BOB"])
        let result = try KeyImport.run(
            exported: Data("sec:alice".utf8), passphrase: Data("p".utf8), crypto: FakeCrypto(),
            storage: InMemoryKeyStorage(), store: store.root)
        #expect(!result.isRecipient)
    }

    @Test func aWrongPassphraseKeepsNothing() throws {
        let storage = InMemoryKeyStorage()
        #expect(throws: FakeFailure.self) {
            try KeyImport.run(
                exported: Data("sec:alice".utf8), passphrase: Data("wrong".utf8), crypto: FakeCrypto(),
                storage: storage, store: FileManager.default.temporaryDirectory)
        }
        #expect(!storage.contains(.openPGP))
    }
}
