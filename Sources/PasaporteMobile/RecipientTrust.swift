import Foundation

/// Trust on first use for the people the phone encrypts for. The phone takes
/// each recipient's public key from the store it pulls, so whoever can push
/// to the store could add a key of their own and read every entry the phone
/// writes after that. The clone records the fingerprint of every recipient's
/// key; a write refuses any key that is not among them until the person
/// accepts it in the app, behind Face ID or Touch ID. A recipient removed
/// from the store needs no approval.
public struct RecipientTrust: Sendable {
    /// The file of trusted fingerprints, in the app group.
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    private struct File: Codable {
        var fingerprints: [String]
    }

    /// The trusted fingerprints; nil when none were ever recorded, as for a
    /// clone made before the phone kept them.
    public func trusted() throws -> Set<String>? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return Set(try JSONDecoder().decode(File.self, from: Data(contentsOf: url)).fingerprints)
    }

    /// Trusts exactly [fingerprints]: what a new clone does.
    public func record(_ fingerprints: Set<String>) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(File(fingerprints: fingerprints.sorted())).write(to: url, options: .atomic)
    }

    /// Trusts [fingerprints] as well as those trusted already.
    public func accept(_ fingerprints: [String]) throws {
        try record((try trusted() ?? []).union(fingerprints))
    }

    /// Those of [fingerprints] not trusted yet, sorted. With nothing
    /// recorded, none is trusted.
    public func untrusted(_ fingerprints: some Sequence<String>) throws -> [String] {
        let trusted = try trusted() ?? []
        return Set(fingerprints).subtracting(trusted).sorted()
    }

    /// The fingerprint of every key the phone may encrypt for: each recipient
    /// that a `.gpg-id` of the store names and `.public-keys` holds. A
    /// recipient without a key, or a key that does not read, is left out;
    /// a write for it fails before it encrypts anyway.
    public static func fingerprints(in root: URL, crypto: any EntryCrypto) -> Set<String> {
        var found = Set<String>()
        for file in Recipients.idFiles(in: root) {
            let ids = Recipients.parse((try? String(contentsOf: file, encoding: .utf8)) ?? "")
            for id in ids {
                guard let key = try? Recipients.publicKeys(for: [id], in: root).first,
                    let fingerprint = try? crypto.fingerprint(of: key)
                else { continue }
                found.insert(fingerprint)
            }
        }
        return found
    }
}
