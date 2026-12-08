# Pasaporte for iOS. Everything in `ci` runs with the command line tools and
# Go; the `bridge` and `app` recipes need Xcode (and XcodeGen for `app`).

set export

# A sibling checkout of pasaporte-mac, when there is one; else Package.swift
# takes PasaporteCore from GitHub.
PASAPORTE_CORE_PATH := env("PASAPORTE_CORE_PATH", if path_exists(justfile_directory() / "../pasaporte-mac/Package.swift") == "true" { justfile_directory() / "../pasaporte-mac" } else { "" })

sources := "Package.swift Sources Tests App Extension Shared"

# List the recipes.
default:
    @just --list

# Lint, build with warnings as errors, test, and type-check the Swift side of the bridge.
ci: lint build test typecheck

# Check the Swift formatting, the Go lints and go.mod.
lint:
    swift-format lint --strict --recursive {{ sources }}
    cd Bridge && golangci-lint run -c .golangci.yml && go mod tidy -diff

# Format every Swift and Go file in place.
fmt:
    swift-format format --in-place --recursive {{ sources }}
    cd Bridge && gofmt -w .

# Build the package with warnings as errors.
build:
    just _swift build -Xswiftc -warnings-as-errors

# Run the package's tests and the bridge's (the bridge's gpg interop test skips without gpg).
test:
    just _swift test
    cd Bridge && go test -race ./...

# Runs swift. A local PasaporteCore has no pin, so SwiftPM deletes the
# committed Package.resolved; it is put back when swift is done.
_swift *args:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "$PASAPORTE_CORE_PATH" ]; then
        pinned="$(mktemp)"
        cp Package.resolved "$pinned"
        trap 'mv "$pinned" Package.resolved' EXIT
    fi
    swift {{ args }}

# Type-check Shared/ against the bridge's generated Objective-C header and the built package, without Xcode.
typecheck: build
    #!/usr/bin/env bash
    set -euo pipefail
    out="build/gobind"
    rm -rf "$out"
    mkdir -p "$out"
    (cd Bridge && go tool gobind -lang=objc -outdir "../$out" .)
    headers="$out/src/gobind"
    printf 'module Bridge {\n    header "Bridge.objc.h"\n    export *\n}\n' >"$headers/module.modulemap"
    bin="$(swift build --show-bin-path)"
    xcrun swiftc -typecheck -swift-version 6 -warnings-as-errors -parse-as-library \
        -target "$(uname -m)-apple-macos15.0" -I "$bin" -I "$bin/Modules" -I "$headers" Shared/*.swift

# Bind the Go bridge for the iPhone and the simulator into build/Bridge.xcframework (needs Xcode).
bridge:
    mkdir -p build/bin
    cd Bridge && go build -o ../build/bin/ golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
    cd Bridge && PATH="$PWD/../build/bin:$PATH" gomobile bind -target=ios,iossimulator -iosversion=18.0 -o ../build/Bridge.xcframework .

# Generate the Xcode project and build the app and its extension for the simulator (needs Xcode and XcodeGen).
app *settings: bridge
    xcodegen
    xcodebuild -project Pasaporte.xcodeproj -scheme Pasaporte -configuration Debug -destination 'generic/platform=iOS Simulator' -derivedDataPath build/DerivedData {{ settings }} build
