import Foundation
import Synchronization
import Testing

@testable import PasaporteMobile

/// Keychain items in a dictionary that fail on the [failAt]th change, as a
/// process killed in the middle of a save would leave them.
final class FailingItems: KeychainItems {
    struct Cut: Error {}

    let state: Mutex<(items: [String: Data], changes: Int)>
    let failAt: Int

    init(_ items: [String: Data], failAt: Int = .max) {
        state = Mutex((items, 0))
        self.failAt = failAt
    }

    func add(_ data: Data, account: String, slot: KeySlot) throws {
        try change { items in
            guard items[account] == nil else { throw KeyStorageError.keychain(errSecDuplicateItem) }
            items[account] = data
        }
    }

    func copy(account: String, slot: KeySlot, reason: String) throws -> Data? {
        state.withLock { $0.items[account] }
    }

    func delete(account: String) throws {
        try change { $0[account] = nil }
    }

    func exists(account: String) -> Bool {
        state.withLock { $0.items[account] != nil }
    }

    private func change(_ body: (inout [String: Data]) throws -> Void) throws {
        try state.withLock { state in
            state.changes += 1
            guard state.changes < failAt else { throw Cut() }
            try body(&state.items)
        }
    }
}

struct KeyStorageTests {
    let old = Data("old key".utf8)
    let new = Data("new key".utf8)

    @Test func aSaveReplacesTheKeyAndLeavesOneItem() throws {
        let items = FailingItems(["openpgp-key": old])
        let storage = KeychainKeyStorage(items: items)
        try storage.save(new, in: .openPGP)
        #expect(try storage.load(.openPGP, reason: "") == new)
        #expect(items.state.withLock { $0.items } == ["openpgp-key": new])
    }

    @Test func aSaveCutOffAtAnyStepLeavesAKey() throws {
        // A save makes five changes; cut it off before each of them.
        for step in 1...5 {
            let items = FailingItems(["openpgp-key": old], failAt: step)
            let storage = KeychainKeyStorage(items: items)
            #expect(throws: FailingItems.Cut.self) { try storage.save(new, in: .openPGP) }
            let loaded = try storage.load(.openPGP, reason: "")
            #expect(loaded == old || loaded == new, "step \(step)")
            #expect(storage.contains(.openPGP))
        }
    }

    @Test func aSaveAfterACutOffSaveCutOffAtAnyStepLeavesAKey() throws {
        // A save cut off after it removed the slot's item leaves only the
        // pending one; the next save makes two changes, cut it off before each.
        for step in 1...2 {
            let items = FailingItems(["openpgp-key.pending": old], failAt: step)
            let storage = KeychainKeyStorage(items: items)
            #expect(throws: FailingItems.Cut.self) { try storage.save(new, in: .openPGP) }
            let loaded = try storage.load(.openPGP, reason: "")
            #expect(loaded == old || loaded == new, "step \(step)")
            #expect(storage.contains(.openPGP))
        }
    }

    @Test func theNextSaveClearsWhatACutOffSaveLeft() throws {
        let items = FailingItems(["ssh-key.pending": old])
        let storage = KeychainKeyStorage(items: items)
        #expect(try storage.load(.ssh, reason: "") == old)
        try storage.save(new, in: .ssh)
        #expect(items.state.withLock { $0.items } == ["ssh-key": new])
        try storage.remove(.ssh)
        #expect(!storage.contains(.ssh))
        #expect(throws: KeyStorageError.missing(.ssh)) { try storage.load(.ssh, reason: "") }
    }
}
