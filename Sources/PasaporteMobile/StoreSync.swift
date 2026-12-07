import Foundation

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
