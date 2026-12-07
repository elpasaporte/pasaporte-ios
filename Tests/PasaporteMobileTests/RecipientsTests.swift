import Foundation
import Testing

@testable import PasaporteMobile

struct RecipientsTests {
    @Test func theNearestGpgIdGoverns() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["ALICE"])
        try store.recipients(["ALICE", "BOB"], in: "team")
        #expect(try Recipients.ids(for: "web/example.com/alice", in: store.root) == ["ALICE"])
        #expect(try Recipients.ids(for: "team/deep/folder/entry", in: store.root) == ["ALICE", "BOB"])
    }

    @Test func commentsAndBlankLinesAreSkipped() {
        #expect(Recipients.parse("# the team\nALICE # laptop\n\n  BOB  \n") == ["ALICE", "BOB"])
    }

    @Test func publicKeysMatchTheirIdsLooselyButAllMustBeThere() throws {
        let store = try TempStore()
        defer { store.remove() }
        try store.recipients(["0xalice", "BOB"], exported: ["ALICE"])
        #expect(throws: Recipients.Failure.missingKeys(["BOB"])) {
            try Recipients.publicKeys(for: "entry", in: store.root)
        }
        try store.write(".public-keys/BOB", Data("pub:BOB".utf8))
        #expect(try Recipients.publicKeys(for: "entry", in: store.root).count == 2)
    }

    @Test func aStoreWithoutGpgIdIsRefused() throws {
        let store = try TempStore()
        defer { store.remove() }
        #expect(throws: Recipients.Failure.noGpgId("entry")) { try Recipients.ids(for: "entry", in: store.root) }
    }
}
