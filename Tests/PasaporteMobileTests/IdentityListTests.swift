import Foundation
import PasaporteCore
import Testing

@testable import PasaporteMobile

struct IdentityListTests {
    @Test func passwordsComeFromNamesUnderADomain() {
        let items = [
            "web/github.com/alice", "web/github.com/alice/password", "notes/plain", "passkeys/github.com/alice",
        ].map { PasswordStore.Item(name: $0) }
        #expect(
            IdentityList.passwords(from: items) == [
                IdentityList.Password(service: "github.com", user: "alice", record: "web/github.com/alice"),
                IdentityList.Password(service: "github.com", user: "alice", record: "web/github.com/alice/password"),
            ])
    }

    @Test func anAliasIsListedUnderItsOwnDomain() {
        let items = [PasswordStore.Item(name: "mail.example.org/bob", aliasOf: "mail.example.com/bob")]
        #expect(IdentityList.passwords(from: items).map(\.service) == ["mail.example.org"])
    }

    @Test func theListRoundTripsThroughItsFile() throws {
        let file = FileManager.default.temporaryDirectory.appending(path: "identities-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        #expect(try IdentityList.load(from: file) == IdentityList())
        let list = IdentityList(
            passwords: [IdentityList.Password(service: "example.com", user: "alice", record: "example.com/alice")],
            passkeys: [
                IdentityList.Passkey(
                    rpId: "example.com", userName: "alice", credentialID: Data([1, 2]), userHandle: Data([3]),
                    record: "passkeys/example.com/alice")
            ],
            errors: ["x: unreadable"])
        try list.save(to: file)
        #expect(try IdentityList.load(from: file) == list)
    }

    @Test func aNewPasskeyIsAddedToTheFileOnce() throws {
        let file = FileManager.default.temporaryDirectory.appending(path: "identities-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        let password = IdentityList.Password(service: "example.com", user: "alice", record: "example.com/alice")
        try IdentityList(passwords: [password]).save(to: file)
        let passkey = IdentityList.Passkey(
            rpId: "example.com", userName: "alice", credentialID: Data([1]), userHandle: Data([2]),
            record: "passkeys/example.com/alice")
        try IdentityList.add(passkey, to: file)
        try IdentityList.add(passkey, to: file)
        #expect(try IdentityList.load(from: file) == IdentityList(passwords: [password], passkeys: [passkey]))
    }
}
