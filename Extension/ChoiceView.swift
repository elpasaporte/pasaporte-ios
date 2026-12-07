import PasaporteCore
import PasaporteMobile
import SwiftUI

/// One row of the extension's list: a password or a passkey to use.
struct Choice: Identifiable, Sendable {
    enum Kind: Sendable {
        case password(record: String, user: String)
        case passkey(IdentityList.Passkey)
    }

    let title: String
    let detail: String
    let kind: Kind

    var id: String {
        switch kind {
        case .password(let record, _): "password:" + record
        case .passkey(let passkey): "passkey:" + Base64URL.encode(passkey.credentialID)
        }
    }
}

@MainActor
final class ChoiceModel: ObservableObject {
    enum State {
        case loading
        case ready([Choice])
        case failed(String)
    }

    @Published private(set) var state = State.loading
    private var onChoose: @MainActor (Choice) async -> Void = { _ in }

    func load(
        _ fetch: @escaping @Sendable () async throws -> [Choice],
        choose: @escaping @MainActor (Choice) async -> Void
    ) {
        state = .loading
        onChoose = choose
        Task {
            do {
                state = .ready(try await fetch())
            } catch {
                fail(error)
            }
        }
    }

    func choose(_ choice: Choice) {
        state = .loading
        Task { await onChoose(choice) }
    }

    func fail(_ error: any Error) {
        state = .failed("\(error)")
    }
}

struct ChoiceView: View {
    @ObservedObject var model: ChoiceModel
    let cancel: () -> Void

    var body: some View {
        NavigationStack {
            Group {
                switch model.state {
                case .loading:
                    ProgressView()
                case .failed(let message):
                    Text(message).foregroundStyle(.red).textSelection(.enabled).padding()
                case .ready(let choices) where choices.isEmpty:
                    Text("Nothing in the store matches this sign-in.").foregroundStyle(.secondary).padding()
                case .ready(let choices):
                    List(choices) { choice in
                        Button {
                            model.choose(choice)
                        } label: {
                            VStack(alignment: .leading) {
                                Text(choice.title)
                                Text(choice.detail).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .accessibilityLabel("\(choice.title), \(choice.detail)")
                    }
                }
            }
            .navigationTitle("Pasaporte")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel, action: cancel)
                }
            }
        }
    }
}
