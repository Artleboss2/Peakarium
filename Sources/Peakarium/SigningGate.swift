// SPDX-License-Identifier: GPL-2.0-or-later

import Darwin
import Foundation

/// Result of the milestone 1 signing gate: load the converted probe
/// container that Sideloadly placed in `Frameworks/`.
enum SigningGateResult: Equatable, Sendable {
    case loaded
    case failed(String)

    /// Loose dylib first, then the framework fallback used when Sideloadly
    /// needs a nested bundle for re-signing.
    static let probeRelativePaths = [
        "Frameworks/libprobe.dylib",
        "Frameworks/libprobe.framework/libprobe",
    ]

    static let probeRelativePath = probeRelativePaths[0]

    /// Load the staged probe when present in the app bundle.
    /// Returns nil for the base shell without a probe container.
    static func run(bundleURL: URL = Bundle.main.bundleURL) -> SigningGateResult? {
        for relativePath in probeRelativePaths {
            let url = bundleURL.appendingPathComponent(relativePath)
            guard FileManager.default.fileExists(atPath: url.path) else {
                continue
            }
            let handle = url.path.withCString { path in
                dlopen(path, RTLD_NOW | RTLD_LOCAL)
            }
            guard let handle else {
                if let error = dlerror() {
                    return .failed(String(cString: error))
                }
                return .failed("unknown dyld error")
            }
            // Leave the image mapped until process exit: this is the signed
            // container the gate proves dyld accepts.
            _ = handle
            return .loaded
        }
        return nil
    }
}
