// SPDX-License-Identifier: GPL-2.0-or-later

import Darwin
import Foundation

/// Result of the milestone 1 signing gate: load the converted probe
/// container that Sideloadly placed in `Frameworks/`.
enum SigningGateResult: Equatable, Sendable {
    case loaded
    case failed(String)

    static let probeRelativePath = "Frameworks/libprobe.dylib"

    /// Load `Frameworks/libprobe.dylib` when the probe IPA staged it.
    /// Returns nil for the base shell without a probe container.
    static func run(bundleURL: URL = Bundle.main.bundleURL) -> SigningGateResult? {
        let url = bundleURL.appendingPathComponent(probeRelativePath)
        guard FileManager.default.fileExists(atPath: url.path) else {
            return nil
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
}
