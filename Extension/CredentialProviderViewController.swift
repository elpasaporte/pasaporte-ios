import AuthenticationServices
import PasaporteCore
import PasaporteMobile
import SwiftUI

/// The AutoFill extension. It reads the store's clone in the app group and
/// decrypts in-process with the key from the Keychain, which Face ID or
/// Touch ID unlocks for each use: that is also the user verification a
/// passkey reports.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = ChoiceModel()

    override func viewDidLoad() {
        super.viewDidLoad()
        let host = UIHostingController(
            rootView: ChoiceView(model: model, cancel: { [weak self] in self?.cancel(.userCanceled) }))
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        host.didMove(toParent: self)
    }

    // MARK: Lists, when the person opens Pasaporte from the keyboard's AutoFill

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let targets = serviceIdentifiers.map { CredentialMatcher.Target.web($0.identifier) }
        model.load {
            // Names only: nothing is decrypted until a row is chosen.
            try Pasaporte.vault().candidates(for: targets).map {
                Choice(title: $0.user, detail: $0.record, kind: .password(record: $0.record, user: $0.user))
            }
        } choose: { [weak self] choice in
            guard case .password(let record, let user) = choice.kind else { return }
            await self?.fillPassword(record: record, user: user)
        }
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let parameters = Parameters(requestParameters)
        model.load {
            // The list the app made: passkey IDs without decrypting anything.
            try IdentityList.load(from: Pasaporte.group().identities).passkeys
                .filter { $0.rpId == parameters.rpId }
                .filter { parameters.allowed.isEmpty || parameters.allowed.contains($0.credentialID) }
                .map { Choice(title: $0.userName, detail: $0.rpId, kind: .passkey($0)) }
        } choose: { [weak self] choice in
            guard case .passkey(let passkey) = choice.kind else { return }
            await self?.assert(parameters.with(allowed: [passkey.credentialID]))
        }
    }

    // MARK: A credential the system already picked from the identity list

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // Every secret needs Face ID or Touch ID first: that is interaction,
        // so the system shows this extension's interface.
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if let request = credentialRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        {
            let parameters = Parameters(
                rpId: identity.relyingPartyIdentifier, clientDataHash: request.clientDataHash,
                allowed: [identity.credentialID], preference: request.userVerificationPreference)
            Task { await assert(parameters) }
        } else if let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity,
            let record = identity.recordIdentifier
        {
            Task { await fillPassword(record: record, user: identity.user) }
        } else {
            cancel(.credentialIdentityNotFound)
        }
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            cancel(.failed)
            return
        }
        let registration = RegistrationRequest(
            rpId: identity.relyingPartyIdentifier, userName: identity.userName, userDisplayName: identity.userName,
            userHandle: identity.userHandle, supportedAlgorithms: request.supportedAlgorithms.map(\.rawValue),
            excluded: (request.excludedCredentials ?? []).map(\.credentialID), verified: true,
            verificationRequired: request.userVerificationPreference == .required)
        Task { await register(registration, clientDataHash: request.clientDataHash) }
    }

    // MARK: Ceremonies

    private func fillPassword(record: String, user: String) async {
        do {
            let password = try await Task.detached {
                try Pasaporte.vault().password(for: record, key: Pasaporte.key(reason: "fill the password of \(user)"))
            }.value
            extensionContext.completeRequest(
                withSelectedCredential: ASPasswordCredential(user: user, password: password), completionHandler: nil)
        } catch KeyStorageError.canceled {
            cancel(.userCanceled)
        } catch {
            model.fail(error)
        }
    }

    /// The key comes out of the Keychain only after Face ID or Touch ID, so
    /// every assertion that gets this far is user-verified.
    private func assert(_ parameters: Parameters) async {
        let request = AssertionRequest(
            rpId: parameters.rpId, clientDataHash: parameters.clientDataHash, allowed: parameters.allowed,
            verified: true, verificationRequired: parameters.preference == .required)
        do {
            let result = try await Task.detached {
                try Pasaporte.vault().assert(
                    request, key: Pasaporte.key(reason: "sign in to \(parameters.rpId) with a passkey"))
            }.value
            extensionContext.completeAssertionRequest(
                using: ASPasskeyAssertionCredential(
                    userHandle: result.userHandle, relyingParty: parameters.rpId, signature: result.signature,
                    clientDataHash: parameters.clientDataHash, authenticatorData: result.authenticatorData,
                    credentialID: result.credentialID),
                completionHandler: nil)
        } catch KeyStorageError.canceled {
            cancel(.userCanceled)
        } catch {
            model.fail(error)
        }
    }

    /// Makes the passkey, pushes it, and only then hands it to the site and
    /// lists it, so that the next sign-in offers it without a refresh.
    private func register(_ request: RegistrationRequest, clientDataHash: Data) async {
        do {
            let result = try await Task.detached {
                try Pasaporte.vault().register(
                    request, key: Pasaporte.key(reason: "save a passkey for \(request.rpId) in your password store"))
            }.value
            // The passkey is in the store already: a list that is not updated
            // only waits for the app's next refresh, so neither failure stops
            // the site from getting it. The store's lock orders both writes
            // after any refresh that read the clone before the push.
            let identity = result.identity
            try? await Task.detached {
                let group = try Pasaporte.group()
                try await StoreLock(url: group.lock).withAsyncLock {
                    try? IdentityList.add(identity, to: group.identities)
                    try? await IdentityStore.add(identity)
                }
            }.value
            extensionContext.completeRegistrationRequest(
                using: ASPasskeyRegistrationCredential(
                    relyingParty: request.rpId, clientDataHash: clientDataHash, credentialID: result.credentialID,
                    attestationObject: result.attestationObject),
                completionHandler: nil)
        } catch MobileVault.Failure.excluded {
            cancel(.matchedExcludedCredential)
        } catch KeyStorageError.canceled {
            cancel(.userCanceled)
        } catch {
            model.fail(error)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: ASExtensionError(code))
    }
}

/// What a passkey assertion needs, from either way the system asks for one.
private struct Parameters: Sendable {
    let rpId: String
    let clientDataHash: Data
    let allowed: [Data]
    let preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference

    init(
        rpId: String, clientDataHash: Data, allowed: [Data],
        preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference
    ) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.allowed = allowed
        self.preference = preference
    }

    init(_ parameters: ASPasskeyCredentialRequestParameters) {
        self.init(
            rpId: parameters.relyingPartyIdentifier, clientDataHash: parameters.clientDataHash,
            allowed: parameters.allowedCredentials, preference: parameters.userVerificationPreference)
    }

    func with(allowed: [Data]) -> Parameters {
        Parameters(rpId: rpId, clientDataHash: clientDataHash, allowed: allowed, preference: preference)
    }
}
