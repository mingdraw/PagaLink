// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PagaLinkMobileSmoke",
    platforms: [.iOS(.v15)],
    products: [
        .library(name: "PagaLinkCore", targets: ["PagaLinkCore"]),
        .library(name: "PacketTunnelExample", targets: ["PacketTunnelExample"])
    ],
    targets: [
        .binaryTarget(name: "PagaLinkCoreFFI", path: "Artifacts/PagaLinkCore.xcframework"),
        .target(name: "PagaLinkCore", dependencies: ["PagaLinkCoreFFI"], path: "Generated",
                linkerSettings: [.linkedFramework("Security"), .linkedLibrary("iconv")]),
        .target(name: "PhysicalDNS", path: "PhysicalDNS",
                linkerSettings: [.linkedLibrary("resolv")]),
        .target(name: "PacketTunnelExample", dependencies: ["PagaLinkCore", "PhysicalDNS"],
                path: "Sources")
    ]
)
