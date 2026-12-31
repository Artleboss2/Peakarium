// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import XCTest

@testable import PeakariumCore

final class LaunchManifestTests: XCTestCase {
    private func manifest(
        schemaVersion: Int = 1,
        libraries: [String] = ["libprobe.so"],
        abis: [String] = ["arm64-v8a"]
    ) -> Data {
        let json = """
        {
          "schemaVersion": \(schemaVersion),
          "packageName": "com.example.probe",
          "label": "Probe",
          "versionName": "1.2.3",
          "versionCode": 7,
          "supportedABIs": [\(abis.map { "\"\($0)\"" }.joined(separator: ", "))],
          "graphics": "angle-metal",
          "entryLibrary": "libprobe.so",
          "libraries": [\(libraries.map { "\"\($0)\"" }.joined(separator: ", "))],
          "assetsDirectory": "Payload/assets"
        }
        """
        return Data(json.utf8)
    }

    func testMissingManifestMeansNoApplication() {
        XCTAssertEqual(LaunchState.decode(manifestData: nil), .noApplication)
    }

    func testValidManifestIsReady() {
        let state = LaunchState.decode(manifestData: manifest())
        guard case .ready(let app) = state else {
            return XCTFail("expected a ready state, got \(state)")
        }
        XCTAssertEqual(app.packageName, "com.example.probe")
        XCTAssertEqual(app.label, "Probe")
        XCTAssertEqual(app.versionCode, 7)
        XCTAssertEqual(app.graphics, .angleMetal)
        XCTAssertEqual(app.libraries, ["libprobe.so"])
    }

    func testUnknownSchemaIsIncompatible() {
        guard case .incompatible(let reason) = LaunchState.decode(manifestData: manifest(schemaVersion: 2)) else {
            return XCTFail("expected an incompatible state")
        }
        XCTAssertTrue(reason.contains("2"))
    }

    func testManifestWithoutLibrariesIsIncompatible() {
        guard case .incompatible = LaunchState.decode(manifestData: manifest(libraries: [])) else {
            return XCTFail("expected an incompatible state")
        }
    }

    func testManifestWithoutArm64IsIncompatible() {
        guard case .incompatible = LaunchState.decode(manifestData: manifest(abis: ["armeabi-v7a"])) else {
            return XCTFail("expected an incompatible state")
        }
    }

    func testCorruptManifestIsIncompatible() {
        guard case .incompatible = LaunchState.decode(manifestData: Data("{".utf8)) else {
            return XCTFail("expected an incompatible state")
        }
    }
}
