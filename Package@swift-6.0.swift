// swift-tools-version:6.0
// Swift 6 and later build with this manifest, in the Swift 6 language mode. Swift 5.9 and 5.10 use Package.swift, which
// is the same apart from the language mode: keep the two in step.

import PackageDescription

let package = Package(
    name: "PgpReader",
    // Verifying signatures uses CryptoKit, which needs these versions. Reading needs only Foundation.
    platforms: [.macOS(.v10_15), .iOS(.v13), .tvOS(.v13), .watchOS(.v6), .visionOS(.v1)],
    products: [
        .library(name: "PgpReader", targets: ["PgpReader"]),
    ],
    targets: [
        .target(name: "PgpReader"),
        .testTarget(name: "PgpReaderTests", dependencies: ["PgpReader"], resources: [.copy("Resources")]),
    ],
    swiftLanguageModes: [.v6]
)
