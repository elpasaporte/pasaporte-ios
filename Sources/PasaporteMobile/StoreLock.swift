import Foundation

/// An exclusive lock on the clone, across processes: the app syncs and the
/// AutoFill extension writes a passkey into the same folder. It also orders
/// the changes to the identity list, which the app rebuilds from the clone
/// and the extension adds a new passkey to. `flock(2)` on a file in the app
/// group; the lock goes with the process if it dies.
public struct StoreLock: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    public enum Failure: Error, Equatable {
        case open(Int32)
    }

    /// Runs [body] with the lock held, waiting for it first.
    public func withLock<T>(_ body: () throws -> T) throws -> T {
        let descriptor = try lock()
        defer { unlock(descriptor) }
        return try body()
    }

    /// Runs [body] with the lock held, waiting for it first; the wait blocks
    /// the thread, so call it off the main actor.
    public func withAsyncLock<T>(_ body: () async throws -> T) async throws -> T {
        let descriptor = try lock()
        defer { unlock(descriptor) }
        return try await body()
    }

    private func lock() throws -> Int32 {
        let descriptor = open(url.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Failure.open(errno) }
        while flock(descriptor, LOCK_EX) != 0 && errno == EINTR {}
        return descriptor
    }

    private func unlock(_ descriptor: Int32) {
        flock(descriptor, LOCK_UN)
        close(descriptor)
    }
}
