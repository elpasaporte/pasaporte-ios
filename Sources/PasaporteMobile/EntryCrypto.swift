import Foundation

/// An unlocked OpenPGP secret key, in binary. It lives in memory only for one
/// unlock: the Keychain holds it behind biometry, and nothing writes it to a file.
public struct SecretKey: Sendable {
    public let bytes: Data

    public init(_ bytes: Data) {
        self.bytes = bytes
    }
}

/// OpenPGP, done on the phone: there is no gpg and no gpg-agent on iOS. The
/// app's implementation is the Go bridge (GopenPGP); tests use a stand-in.
public protocol EntryCrypto: Sendable {
    /// Reads an exported secret key, armored or binary, and unlocks it with
    /// its passphrase. A wrong passphrase throws.
    func unlock(_ exported: Data, passphrase: Data) throws -> SecretKey

    /// The primary fingerprint of a key, in upper-case hex as `.gpg-id` holds it.
    func fingerprint(of key: Data) throws -> String

    /// Decrypts an entry's `.gpg` file.
    func decrypt(_ message: Data, with key: SecretKey) throws -> Data

    /// Encrypts for every public key in [recipients], in binary, as gopass writes an entry.
    func encrypt(_ plaintext: Data, for recipients: [Data]) throws -> Data
}
