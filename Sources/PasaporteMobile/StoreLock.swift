import Foundation

/// An exclusive lock on the clone, across processes: the app syncs and the
/// AutoFill extension writes a passkey into the same folder. `flock(2)` on a
/// file in the app group; the lock goes with the process if it dies.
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
        let descriptor = open(url.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Failure.open(errno) }
        defer { close(descriptor) }
        while flock(descriptor, LOCK_EX) != 0 && errno == EINTR {}
        defer { flock(descriptor, LOCK_UN) }
        return try body()
    }
}
