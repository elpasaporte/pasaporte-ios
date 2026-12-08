import Foundation
import Testing

@testable import PasaporteMobile

struct SettingsTests {
    @Test func settingsRoundTripAndDefaultToEmpty() throws {
        let file = FileManager.default.temporaryDirectory.appending(path: "settings-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        #expect(try MobileSettings.load(from: file) == MobileSettings())
        let settings = MobileSettings(remote: "git@example.com:owner/store.git", authorName: "Phone")
        try settings.save(to: file)
        #expect(try MobileSettings.load(from: file) == settings)
    }

    @Test func theAppGroupKeepsEverythingInItsContainer() {
        let group = AppGroup(container: URL(filePath: "/container"))
        for url in [
            group.store, group.identities, group.knownHosts, group.settings, group.lock, group.trustedRecipients,
        ] {
            #expect(url.path.hasPrefix("/container/"))
        }
    }

    @Test func onlyTheOpenPGPKeyNeedsBiometry() {
        #expect(KeySlot.openPGP.needsBiometry)
        #expect(!KeySlot.ssh.needsBiometry)
    }

    @Test func theLockRunsItsBodyAndCanBeTakenAgain() async throws {
        let url = FileManager.default.temporaryDirectory.appending(path: "lock-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: url) }
        let lock = StoreLock(url: url)
        #expect(try lock.withLock { 1 } == 1)
        #expect(try lock.withLock { 2 } == 2)
        let three = try await lock.withAsyncLock {
            await Task.yield()
            return 3
        }
        #expect(three == 3)
    }
}
