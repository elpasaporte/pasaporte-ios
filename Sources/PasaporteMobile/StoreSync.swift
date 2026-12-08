import Foundation
import Synchronization

public enum SyncError: Error, Equatable, CustomStringConvertible {
    /// The remote moved on since the last pull: pull, and make the change again.
    case rejected(String)
    /// The clone cannot fast-forward to the remote; only a reset helps.
    case diverged(String)
    case failed(String)

    public var description: String {
        switch self {
        case .rejected(let message), .diverged(let message), .failed(let message): message
        }
    }
}

/// git, done on the phone: a full clone of the store in the app group, pulled
/// with fast-forwards only. The app's implementation is the Go bridge
/// (go-git over SSH); tests use a stand-in.
///
/// A write counts only once it is on the remote. `publish` commits and pushes
/// one file; when either fails, the clone goes back to where it was, so the
/// phone never holds a commit the remote lacks and a pull never diverges.
public protocol StoreSync: Sendable {
    func clone(into store: URL) throws(SyncError)
    func pull(_ store: URL) throws(SyncError)
    /// Commits the file at [path], relative to [store], with [message] and pushes it.
    func publish(_ store: URL, path: String, message: String) throws(SyncError)
    func resetToRemote(_ store: URL) throws(SyncError)
}

/// A `StoreSync` built only when the vault first needs git, which is for a
/// write. Reading a password needs no SSH key and no remote, so the
/// extension can fill one before either is set up. A failure to build the
/// sync is a failed sync, with the builder's message.
public final class LazySync: StoreSync {
    private let make: @Sendable () throws -> any StoreSync
    private let built = Mutex<(any StoreSync)?>(nil)

    public init(_ make: @escaping @Sendable () throws -> any StoreSync) {
        self.make = make
    }

    public func clone(into store: URL) throws(SyncError) { try sync().clone(into: store) }
    public func pull(_ store: URL) throws(SyncError) { try sync().pull(store) }

    public func publish(_ store: URL, path: String, message: String) throws(SyncError) {
        try sync().publish(store, path: path, message: message)
    }

    public func resetToRemote(_ store: URL) throws(SyncError) { try sync().resetToRemote(store) }

    private func sync() throws(SyncError) -> any StoreSync {
        do {
            return try built.withLock { built in
                if let built { return built }
                let sync = try make()
                built = sync
                return sync
            }
        } catch {
            throw .failed((error as? LocalizedError)?.errorDescription ?? "\(error)")
        }
    }
}
