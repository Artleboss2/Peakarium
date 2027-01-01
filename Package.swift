// swift-tools-version: 6.0
// SPDX-License-Identifier: GPL-2.0-or-later

import PackageDescription

let package = Package(
    name: "Peakarium",
    platforms: [.iOS("26.0"), .macOS(.v14)],
    products: [
        .library(name: "Peakarium", targets: ["Peakarium"]),
        .library(name: "PeakariumCore", targets: ["PeakariumCore"]),
    ],
    targets: [
        .target(
            name: "PeakariumCore",
            path: "Sources/PeakariumCore"
        ),
        .target(
            name: "Peakarium",
            dependencies: ["PeakariumCore"],
            path: "Sources/Peakarium"
        ),
        .testTarget(
            name: "PeakariumCoreTests",
            dependencies: ["PeakariumCore"],
            path: "Tests/PeakariumCoreTests"
        ),
    ]
)
