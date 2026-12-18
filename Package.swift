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
        .executable(name: "AgentStats", targets: ["AgentStatsApp"]),
        .executable(name: "AgentStatsEndpointSecurity", targets: ["AgentStatsEndpointSecurity"]),
        .executable(name: "AgentStatsNetworkFilter", targets: ["AgentStatsNetworkFilter"])
    ],
    targets: [
        .target(
            name: "AgentStatsCore",
            path: "Sources/AgentStatsCore",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                .linkedLibrary("sqlite3"),
                .linkedLibrary("bsm")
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
                .linkedFramework("ServiceManagement"),
                .linkedFramework("SystemExtensions"),
                .linkedFramework("NetworkExtension")
            ]
        ),
        .executableTarget(
            name: "AgentStatsEndpointSecurity",
            dependencies: ["AgentStatsCore"],
            path: "Sources/AgentStatsEndpointSecurity",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                .linkedLibrary("EndpointSecurity"),
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "AgentStatsNetworkFilter",
            dependencies: ["AgentStatsCore"],
            path: "Sources/AgentStatsNetworkFilter",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                .linkedFramework("NetworkExtension"),
                .linkedFramework("Network"),
                .linkedFramework("Security")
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
