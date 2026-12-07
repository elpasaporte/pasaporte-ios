import Foundation
import LocalAuthentication
import Security

/// The two secrets the phone keeps. Each is one Keychain item, shared by the
/// app and the AutoFill extension through a keychain access group, and never
/// leaves the device.
public enum KeySlot: String, Sendable, CaseIterable {
    /// The unlocked OpenPGP secret key. Every read asks for Face ID or Touch
    /// ID, and a new enrolment makes the item unreadable: import the key again.
    case openPGP = "openpgp-key"
    /// The SSH key that pulls and pushes the store. Readable after the first
    /// unlock without biometry, so a sync needs no face: the remote holds only
    /// ciphertext.
    case ssh = "ssh-key"

    var needsBiometry: Bool { self == .openPGP }
}

public enum KeyStorageError: Error, Equatable, CustomStringConvertible {
    case missing(KeySlot)
    case canceled
    case keychain(OSStatus)

    public var description: String {
        switch self {
        case .missing(.openPGP): "no OpenPGP key: import yours in Pasaporte"
        case .missing(.ssh): "no SSH key: import yours in Pasaporte"
        case .canceled: "Face ID or Touch ID was canceled"
        case .keychain(let status):
            "the Keychain failed: \(SecCopyErrorMessageString(status, nil) as String? ?? String(status))"
        }
    }
}

/// Where the keys are kept: the Keychain on the phone, a dictionary in tests.
public protocol KeyStorage: Sendable {
    func save(_ data: Data, in slot: KeySlot) throws
    /// The slot's data. A slot that needs biometry shows the system's prompt
    /// with [reason] and blocks until it is answered: call it off the main thread.
    func load(_ slot: KeySlot, reason: String) throws -> Data
    func remove(_ slot: KeySlot) throws
    /// Whether the slot holds anything, without asking for biometry.
    func contains(_ slot: KeySlot) -> Bool
}

/// The Keychain, with the items in an access group the app and the extension share.
public struct KeychainKeyStorage: KeyStorage {
    public static let service = "io.github.elpasaporte.pasaporte"

    /// The keychain access group: `<team ID>.io.github.elpasaporte.pasaporte`.
    public let accessGroup: String

    public init(accessGroup: String) {
        self.accessGroup = accessGroup
    }

    public func save(_ data: Data, in slot: KeySlot) throws {
        try? remove(slot)
        var error: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = slot.needsBiometry ? .biometryCurrentSet : []
        let protection =
            slot.needsBiometry
            ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard let access = SecAccessControlCreateWithFlags(nil, protection, flags, &error) else {
            throw KeyStorageError.keychain(errSecParam)
        }
        var query = base(slot)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeyStorageError.keychain(status) }
    }

    public func load(_ slot: KeySlot, reason: String) throws -> Data {
        var query = base(slot)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if slot.needsBiometry {
            let context = LAContext()
            context.localizedReason = reason
            query[kSecUseAuthenticationContext as String] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { throw KeyStorageError.keychain(errSecDecode) }
            return data
        case errSecItemNotFound: throw KeyStorageError.missing(slot)
        case errSecUserCanceled, errSecAuthFailed: throw KeyStorageError.canceled
        default: throw KeyStorageError.keychain(status)
        }
    }

    public func remove(_ slot: KeySlot) throws {
        let status = SecItemDelete(base(slot) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeyStorageError.keychain(status) }
    }

    public func contains(_ slot: KeySlot) -> Bool {
        var query = base(slot)
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        // An item behind biometry answers "interaction not allowed": it is there.
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    private func base(_ slot: KeySlot) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: slot.rawValue,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
