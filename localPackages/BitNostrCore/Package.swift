// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "BitNostrCore",
    platforms: [
        .iOS(.v18),
        .macOS(.v15)
    ],
    products: [
        .library(
            name: "BitNostrCore",
            targets: ["BitNostrCore"]
        )
    ],
    dependencies: [
        .package(path: "../BitChatCore")
    ],
    targets: [
        .target(
            name: "BitNostrCore",
            dependencies: [
                .product(name: "BitChatCore", package: "BitChatCore")
            ],
            swiftSettings: [
                .unsafeFlags(["-Osize"], .when(configuration: .release))
            ]
        ),
        .testTarget(
            name: "BitNostrCoreTests",
            dependencies: [
                "BitNostrCore",
                .product(name: "BitChatCore", package: "BitChatCore")
            ]
        )
    ],
    swiftLanguageModes: [.v6]
)
