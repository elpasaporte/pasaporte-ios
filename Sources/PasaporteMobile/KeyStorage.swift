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
///
/// A slot is one item, but a save never leaves a moment without a key: the
/// new data goes first to a second item, the slot's pending one, then
/// replaces the slot's item, and only then is the pending item removed. A
/// read takes the slot's item, or the pending one when a save was cut off
/// after it removed the old item. When the slot's item is missing, the
/// pending one may be the only key, so the new data goes straight into the
/// slot and the pending item is removed after it. No step renames an item,
/// because changing an item behind biometry would ask for a face.
public struct KeychainKeyStorage: KeyStorage {
    public static let service = "io.github.elpasaporte.pasaporte"

    let items: any KeychainItems

    /// [accessGroup] is `<team ID>.io.github.elpasaporte.pasaporte`.
    public init(accessGroup: String) {
        self.init(items: SecKeychainItems(accessGroup: accessGroup))
    }

    init(items: any KeychainItems) {
        self.items = items
    }

    public func save(_ data: Data, in slot: KeySlot) throws {
        guard items.exists(account: slot.rawValue) else {
            try items.add(data, account: slot.rawValue, slot: slot)
            try items.delete(account: slot.pendingAccount)
            return
        }
        try items.delete(account: slot.pendingAccount)
        try items.add(data, account: slot.pendingAccount, slot: slot)
        try items.delete(account: slot.rawValue)
        try items.add(data, account: slot.rawValue, slot: slot)
        try items.delete(account: slot.pendingAccount)
    }

    public func load(_ slot: KeySlot, reason: String) throws -> Data {
        for account in [slot.rawValue, slot.pendingAccount] {
            if let data = try items.copy(account: account, slot: slot, reason: reason) { return data }
        }
        throw KeyStorageError.missing(slot)
    }

    public func remove(_ slot: KeySlot) throws {
        try items.delete(account: slot.rawValue)
        try items.delete(account: slot.pendingAccount)
    }

    public func contains(_ slot: KeySlot) -> Bool {
        items.exists(account: slot.rawValue) || items.exists(account: slot.pendingAccount)
    }
}

extension KeySlot {
    /// Where a save puts the new data before it replaces the slot's item.
    var pendingAccount: String { rawValue + ".pending" }
}

/// The Keychain's items by account: what `KeychainKeyStorage` is made of.
/// Tests replace it to cut a save off at every step.
protocol KeychainItems: Sendable {
    /// Adds an item with the slot's protection; one must not be there.
    func add(_ data: Data, account: String, slot: KeySlot) throws
    /// The item's data, or nil when there is none.
    func copy(account: String, slot: KeySlot, reason: String) throws -> Data?
    /// Removes the item; one that is not there is no error.
    func delete(account: String) throws
    /// Whether the item is there, without asking for biometry.
    func exists(account: String) -> Bool
}

struct SecKeychainItems: KeychainItems {
    let accessGroup: String

    func add(_ data: Data, account: String, slot: KeySlot) throws {
        var error: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = slot.needsBiometry ? .biometryCurrentSet : []
        let protection =
            slot.needsBiometry
            ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard let access = SecAccessControlCreateWithFlags(nil, protection, flags, &error) else {
            throw error?.takeRetainedValue() ?? KeyStorageError.keychain(errSecParam)
        }
        var query = base(account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeyStorageError.keychain(status) }
    }

    func copy(account: String, slot: KeySlot, reason: String) throws -> Data? {
        var query = base(account)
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
        case errSecItemNotFound: return nil
        case errSecUserCanceled, errSecAuthFailed: throw KeyStorageError.canceled
        default: throw KeyStorageError.keychain(status)
        }
    }

    func delete(account: String) throws {
        let status = SecItemDelete(base(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeyStorageError.keychain(status) }
    }

    func exists(account: String) -> Bool {
        var query = base(account)
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        // An item behind biometry answers "interaction not allowed": it is there.
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    private func base(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: KeychainKeyStorage.service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
