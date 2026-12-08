// swift-tools-version: 6.2

import Foundation
import PackageDescription

// PasaporteCore (the store's names, the matcher and gopass's passkey format)
// comes from pasaporte-mac. Xcode and CI take it by URL at one commit, the
// same one project.yml names, so that a push to pasaporte-mac cannot change
// what builds here; move both together. PASAPORTE_CORE_PATH points at a
// local checkout instead, which the justfile sets when ../pasaporte-mac
// exists.
let corePath = ProcessInfo.processInfo.environment["PASAPORTE_CORE_PATH"].flatMap { $0.isEmpty ? nil : $0 }
let core: Package.Dependency =
    corePath.map { .package(path: $0) }
    ?? .package(
        url: "https://github.com/elpasaporte/pasaporte-mac", revision: "e7003edc58b257e41e28f99dc7459dd7cc6fd581")

// With the command line tools only, SwiftPM does not always pass the
// swift-testing macro plugin to the test target (`plugin for module
// 'TestingMacros' not found`). Without Xcode the plugin is named here; with
// Xcode, as on CI, SwiftPM finds it and this is empty.
let testingMacros = "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"
let testSettings: [SwiftSetting] =
    FileManager.default.fileExists(atPath: "/Applications/Xcode.app")
        || !FileManager.default.fileExists(atPath: testingMacros)
    ? [] : [.unsafeFlags(["-load-plugin-library", testingMacros])]

// What builds and tests without Xcode: the vault, the store's recipients, the
// identity list and the interfaces the app fills with the Go bridge (OpenPGP
// and git) and the Keychain. The app and its AutoFill extension are in App/,
// Extension/ and Shared/, built by the Xcode project that project.yml describes.
let package = Package(
    name: "PasaporteMobile",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [
        .library(name: "PasaporteMobile", targets: ["PasaporteMobile"])
    ],
    dependencies: [core],
    targets: [
        // Foundation, Security and LocalAuthentication only: no UIKit, no SwiftUI.
        .target(
            name: "PasaporteMobile",
            dependencies: [.product(name: "PasaporteCore", package: "pasaporte-mac")]
        ),
        .testTarget(
            name: "PasaporteMobileTests",
            dependencies: ["PasaporteMobile", .product(name: "PasaporteCore", package: "pasaporte-mac")],
            swiftSettings: testSettings
        ),
    ]
)
