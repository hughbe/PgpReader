// swift-tools-version:5.9
// Swift 5.9 and 5.10 build with this manifest. Swift 6 and later use Package@swift-6.0.swift, which is the same but
// builds in the Swift 6 language mode: keep the two in step.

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
    ]
)
