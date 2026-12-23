// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "BitFoundation",
    platforms: [
        .iOS(.v18),
        .macOS(.v15)
    ],
    products: [
        .library(
            name: "BitFoundation",
            targets: ["BitFoundation"]
        )
    ],
    dependencies: [
        .package(path: "../BitChatCore"),
        .package(path: "../BitLogger")
    ],
    targets: [
        .target(
            name: "BitFoundation",
            dependencies: [
                .product(name: "BitChatCore", package: "BitChatCore"),
                .product(name: "BitLogger", package: "BitLogger")
            ],
            path: "Sources",
            swiftSettings: [
                .enableExperimentalFeature("StrictConcurrency"),
                .unsafeFlags(["-Osize"], .when(configuration: .release))
            ]
        ),
        .testTarget(
            name: "BitFoundationTests",
            dependencies: [
                "BitFoundation",
                .product(name: "BitChatCore", package: "BitChatCore")
            ]
        )
    ],
    swiftLanguageModes: [.v5]
)
