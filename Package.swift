// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentStats",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "AgentStatsCore", targets: ["AgentStatsCore"]),
        .executable(name: "event-forwarder", targets: ["EventForwarder"]),
        .executable(name: "AgentStats", targets: ["AgentStatsApp"])
    ],
    targets: [
        .target(
            name: "AgentStatsCore",
            path: "Sources/AgentStatsCore",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .executableTarget(
            name: "EventForwarder",
            dependencies: ["AgentStatsCore"],
            path: "Sources/EventForwarder",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .executableTarget(
            name: "AgentStatsApp",
            dependencies: ["AgentStatsCore"],
            path: "Sources/AgentStatsApp",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("ServiceManagement")
            ]
        ),
        .testTarget(
            name: "AgentStatsCoreTests",
            dependencies: ["AgentStatsCore"],
            path: "Tests/AgentStatsCoreTests",
            resources: [
                .copy("Fixtures")
            ],
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        )
    ]
)
