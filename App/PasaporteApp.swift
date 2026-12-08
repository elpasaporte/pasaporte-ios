import PasaporteCore
import PasaporteMobile
import SwiftUI
import UniformTypeIdentifiers

@main
struct PasaporteApp: App {
    var body: some Scene {
        WindowGroup {
            NavigationStack {
                SetupView()
                    .navigationTitle("Pasaporte")
            }
        }
    }
}

/// The one screen: where the store lives, the two keys, the clone, and the
/// button that refreshes the system's AutoFill list.
struct SetupView: View {
    @StateObject private var model = SetupModel()
    @State private var importing: KeySlot?
    @State private var pendingKey: Data?
    @State private var passphrase = ""

    var body: some View {
        Form {
            Section("Store") {
                TextField("SSH URL", text: $model.settings.remote, prompt: Text("git@github.com:owner/store.git"))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Commit author", text: $model.settings.authorName)
                TextField("Commit email", text: $model.settings.authorEmail)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                VStack(alignment: .leading) {
                    Text("known_hosts").font(.caption).foregroundStyle(.secondary)
                    TextEditor(text: $model.knownHosts)
                        .font(.caption.monospaced())
                        .frame(minHeight: 80)
                        .accessibilityLabel("The server's known_hosts lines")
                }
                Button("Save", action: model.save)
            }
            Section("Keys") {
                LabeledContent("OpenPGP key", value: model.hasOpenPGPKey ? "Imported" : "None")
                Button("Import the OpenPGP secret key") { importing = .openPGP }
                LabeledContent("SSH key", value: model.hasSSHKey ? "Imported" : "None")
                Button("Import the SSH key") { importing = .ssh }
            }
            Section("Clone") {
                Button(model.isCloned ? "Pull" : "Clone") { Task { await model.sync() } }
                if model.diverged {
                    Button("Reset the clone to the remote", role: .destructive) { Task { await model.reset() } }
                }
            }
            if !model.newRecipients.isEmpty {
                Section {
                    ForEach(model.newRecipients, id: \.self) { fingerprint in
                        Text(fingerprint)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                    Button("Accept") { Task { await model.acceptRecipients() } }
                } header: {
                    Text("New recipients")
                } footer: {
                    Text(
                        "The store names keys this phone did not have when it cloned. Pasaporte writes no passkey "
                            + "until you accept them: check each fingerprint with its owner first.")
                }
            }
            Section("AutoFill") {
                Button("Refresh the AutoFill list") { Task { await model.refresh() } }
                Text("Then turn Pasaporte on in Settings > General > AutoFill & Passwords.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if !model.message.isEmpty {
                Section {
                    Text(model.message)
                        .textSelection(.enabled)
                        .accessibilityLabel("Status: \(model.message)")
                }
            }
        }
        .disabled(model.busy)
        .task { await model.checkRecipients() }
        .fileImporter(
            isPresented: Binding(get: { importing != nil }, set: { if !$0 { importing = nil } }),
            allowedContentTypes: [.data, .plainText]
        ) { result in
            guard let slot = importing else { return }
            importing = nil
            guard let data = model.read(result) else { return }
            if slot == .openPGP {
                pendingKey = data
            } else {
                model.importSSHKey(data)
            }
        }
        .alert(
            "Passphrase",
            isPresented: Binding(get: { pendingKey != nil }, set: { if !$0 { pendingKey = nil } })
        ) {
            SecureField("Passphrase", text: $passphrase)
            Button("Import") {
                if let key = pendingKey { Task { await model.importOpenPGPKey(key, passphrase: passphrase) } }
                passphrase = ""
                pendingKey = nil
            }
            Button("Cancel", role: .cancel) {
                passphrase = ""
                pendingKey = nil
            }
        } message: {
            Text("The key is unlocked once and kept in the Keychain behind Face ID or Touch ID.")
        }
    }
}

@MainActor
final class SetupModel: ObservableObject {
    @Published var settings = MobileSettings()
    @Published var knownHosts = ""
    @Published var message = ""
    @Published private(set) var busy = false
    @Published private(set) var hasOpenPGPKey = false
    @Published private(set) var hasSSHKey = false
    @Published private(set) var isCloned = false
    @Published private(set) var diverged = false
    /// Fingerprints of recipients the store names and the phone has not trusted.
    @Published private(set) var newRecipients: [String] = []

    init() {
        do {
            let group = try Pasaporte.group()
            settings = try MobileSettings.load(from: group.settings)
            knownHosts = (try? String(contentsOf: group.knownHosts, encoding: .utf8)) ?? ""
        } catch {
            message = error.localizedDescription
        }
        updateStatus()
    }

    func save() {
        do {
            let group = try Pasaporte.group()
            try settings.save(to: group.settings)
            try knownHosts.write(to: group.knownHosts, atomically: true, encoding: .utf8)
            message = "Saved."
        } catch {
            message = "Could not save: \(error.localizedDescription)"
        }
    }

    func read(_ result: Result<URL, any Error>) -> Data? {
        do {
            let url = try result.get()
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            return try Data(contentsOf: url)
        } catch {
            message = "Could not read the file: \(error.localizedDescription)"
            return nil
        }
    }

    func importOpenPGPKey(_ exported: Data, passphrase: String) async {
        await run { () throws -> String in
            let result = try KeyImport.run(
                exported: exported, passphrase: Data(passphrase.utf8), crypto: GoCrypto(),
                storage: Pasaporte.storage, store: try Pasaporte.group().store)
            return result.isRecipient
                ? "Imported \(result.fingerprint)."
                : "Imported \(result.fingerprint), but the store's .gpg-id does not name it."
        }
    }

    func importSSHKey(_ key: Data) {
        do {
            try Pasaporte.storage.save(key, in: .ssh)
            message = "Imported the SSH key."
        } catch {
            message = "Could not keep the SSH key: \(error)"
        }
        updateStatus()
    }

    func sync() async {
        save()
        let cloned = isCloned
        await run { () throws -> String in
            let group = try Pasaporte.group()
            let sync = try Pasaporte.sync()
            if cloned {
                try StoreLock(url: group.lock).withLock { try sync.pull(group.store) }
                return "Pulled."
            }
            try sync.clone(into: group.store)
            // Trust on first use: the recipients of the new clone.
            try RecipientTrust(url: group.trustedRecipients)
                .record(RecipientTrust.fingerprints(in: group.store, crypto: GoCrypto()))
            return "Cloned."
        }
        await checkRecipients()
    }

    /// Lists the store's recipients the phone has not trusted.
    func checkRecipients() async {
        guard isCloned else { return }
        do {
            newRecipients = try await Task.detached { try Pasaporte.newRecipients() }.value
        } catch {
            message = "Could not read the store's recipients: \(error)"
        }
    }

    /// Trusts the listed recipients after Face ID or Touch ID.
    func acceptRecipients() async {
        let fingerprints = newRecipients
        do {
            try await Pasaporte.acceptRecipients(fingerprints)
            message = "Accepted \(fingerprints.joined(separator: ", "))."
        } catch {
            message = "Not accepted: \(error.localizedDescription)"
        }
        await checkRecipients()
    }

    func reset() async {
        await run { () throws -> String in
            let group = try Pasaporte.group()
            let sync = try Pasaporte.sync()
            try StoreLock(url: group.lock).withLock { try sync.resetToRemote(group.store) }
            return "The clone is the remote's again."
        }
        await checkRecipients()
    }

    /// Decrypts the passkey entries (Face ID or Touch ID first), keeps the
    /// list in the app group and hands it to the system. The lock spans the
    /// read of the clone and both writes, so that a passkey the extension
    /// adds meanwhile lands after this list, not under it.
    func refresh() async {
        await run { () throws -> String in
            let group = try Pasaporte.group()
            let vault = try Pasaporte.vault()
            let key = try Pasaporte.key(reason: "list your passkeys for AutoFill")
            let list = try await StoreLock(url: group.lock).withAsyncLock {
                let list = vault.identities(key: key)
                try list.save(to: group.identities)
                try await IdentityStore.replace(with: list)
                return list
            }
            return "\(list.passwords.count) passwords and \(list.passkeys.count) passkeys are offered."
                + (list.errors.isEmpty ? "" : "\nNot read:\n" + list.errors.joined(separator: "\n"))
        }
    }

    /// Runs [work] off the main thread, shows what it says, and updates the status.
    private func run(_ work: @escaping @Sendable () async throws -> String) async {
        busy = true
        defer {
            busy = false
            updateStatus()
        }
        do {
            message = try await Task.detached(operation: work).value
            diverged = false
        } catch let failure as SyncError {
            if case .diverged = failure { diverged = true }
            message = failure.description
        } catch {
            message = "\(error)"
        }
    }

    private func updateStatus() {
        let storage = Pasaporte.storage
        hasOpenPGPKey = storage.contains(.openPGP)
        hasSSHKey = storage.contains(.ssh)
        isCloned =
            (try? Pasaporte.group()).map {
                FileManager.default.fileExists(atPath: $0.store.appending(path: ".git").path)
            } ?? false
    }
}
