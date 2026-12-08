import Foundation

/// Who an entry is encrypted for, as gopass decides it: the `.gpg-id` of the
/// entry's folder, or of the nearest folder above it. The phone has no GPG
/// keyring, so each recipient's public key comes from the store's
/// `.public-keys/<id>`, which gopass exports there.
public enum Recipients {
    public static let idFile = ".gpg-id"
    public static let keyFolder = ".public-keys"

    public enum Failure: Error, Equatable, CustomStringConvertible {
        /// No `.gpg-id` from the entry's folder up to the store's root.
        case noGpgId(String)
        /// Recipients whose public key is not in `.public-keys`. The phone
        /// never encrypts for fewer people than `.gpg-id` names.
        case missingKeys([String])

        public var description: String {
            switch self {
            case .noGpgId(let name): "no .gpg-id for \(name)"
            case .missingKeys(let ids):
                "no public key in .public-keys for \(ids.joined(separator: ", ")); run gopass sync on the desktop"
            }
        }
    }

    /// The `.gpg-id` that governs the entry [name]: the folder's own, or the nearest above.
    public static func idFile(for name: String, in root: URL) -> URL? {
        var folders = name.split(separator: "/").dropLast().map(String.init)
        while true {
            let candidate = folders.reduce(root) { $0.appending(path: $1, directoryHint: .isDirectory) }
                .appending(path: idFile)
            if FileManager.default.fileExists(atPath: candidate.path) { return candidate }
            if folders.isEmpty { return nil }
            folders.removeLast()
        }
    }

    /// The ids of a `.gpg-id` file: one per line, comments and blank lines skipped.
    public static func parse(_ text: String) -> [String] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            let id = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
                .trimmingCharacters(in: .whitespaces)
            return id.isEmpty ? nil : id
        }
    }

    public static func ids(for name: String, in root: URL) throws(Failure) -> [String] {
        guard let file = idFile(for: name, in: root), let text = try? String(contentsOf: file, encoding: .utf8)
        else { throw .noGpgId(name) }
        let ids = parse(text)
        guard !ids.isEmpty else { throw .noGpgId(name) }
        return ids
    }

    /// Every `.gpg-id` in the store, outside `.git`.
    public static func idFiles(in root: URL) -> [URL] {
        guard let walk = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else { return [] }
        var found: [URL] = []
        for case let url as URL in walk {
            if url.lastPathComponent == ".git" {
                walk.skipDescendants()
            } else if url.lastPathComponent == idFile {
                found.append(url)
            }
        }
        return found
    }

    /// The public key of every recipient of [name]; throws, naming them, when any is missing.
    public static func publicKeys(for name: String, in root: URL) throws(Failure) -> [Data] {
        try publicKeys(for: try ids(for: name, in: root), in: root)
    }

    /// The public key of each of [ids]; throws, naming them, when any is missing.
    public static func publicKeys(for ids: [String], in root: URL) throws(Failure) -> [Data] {
        let folder = root.appending(path: keyFolder, directoryHint: .isDirectory)
        let exported = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        var keys: [Data] = []
        var missing: [String] = []
        for id in ids {
            // gopass names the file as .gpg-id names the recipient; a
            // fingerprint may differ in case or carry a 0x prefix.
            let wanted = normalized(id)
            if let file = exported.first(where: { normalized($0) == wanted }),
                let key = try? Data(contentsOf: folder.appending(path: file))
            {
                keys.append(key)
            } else {
                missing.append(id)
            }
        }
        guard missing.isEmpty else { throw .missingKeys(missing) }
        return keys
    }

    private static func normalized(_ id: String) -> String {
        let upper = id.uppercased()
        return upper.hasPrefix("0X") ? String(upper.dropFirst(2)) : upper
    }
}
