// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

/// Graphics bridge the build tool selected for the embedded application.
public enum GraphicsBackend: String, Codable, Sendable {
    case angleMetal = "angle-metal"
    case angleVulkan = "angle-vulkan"
    case moltenVK = "moltenvk"
}

/// The manifest the build tool embeds at the root of the app bundle as
/// `peakarium.json`. The build tool owns the file; the app only reads it.
public struct EmbeddedApp: Codable, Equatable, Sendable {
    public var schemaVersion: Int
    public var packageName: String
    public var label: String
    public var versionName: String
    public var versionCode: Int
    public var supportedABIs: [String]
    public var graphics: GraphicsBackend
    public var entryLibrary: String?
    public var libraries: [String]
    public var assetsDirectory: String?

    public init(
        schemaVersion: Int,
        packageName: String,
        label: String,
        versionName: String,
        versionCode: Int,
        supportedABIs: [String],
        graphics: GraphicsBackend,
        entryLibrary: String?,
        libraries: [String],
        assetsDirectory: String?
    ) {
        self.schemaVersion = schemaVersion
        self.packageName = packageName
        self.label = label
        self.versionName = versionName
        self.versionCode = versionCode
        self.supportedABIs = supportedABIs
        self.graphics = graphics
        self.entryLibrary = entryLibrary
        self.libraries = libraries
        self.assetsDirectory = assetsDirectory
    }
}

/// What the app knows before it starts a guest.
public enum LaunchState: Equatable, Sendable {
    /// No `peakarium.json` in the bundle: this is the base IPA alone.
    case noApplication
    /// The manifest names an embedded application Peakarium can try to start.
    case ready(EmbeddedApp)
    /// The manifest exists but Peakarium cannot use it.
    case incompatible(reason: String)

    public static let manifestResourceName = "peakarium"
    public static let currentSchemaVersion = 1

    /// Reads a manifest. `nil` means the bundle holds no manifest.
    public static func decode(manifestData: Data?) -> LaunchState {
        guard let manifestData else { return .noApplication }
        let app: EmbeddedApp
        do {
            app = try JSONDecoder().decode(EmbeddedApp.self, from: manifestData)
        } catch {
            return .incompatible(reason: "Manifeste illisible.")
        }
        guard app.schemaVersion == currentSchemaVersion else {
            return .incompatible(reason: "Version de manifeste non prise en charge (\(app.schemaVersion)).")
        }
        guard !app.libraries.isEmpty else {
            return .incompatible(reason: "Le manifeste ne nomme aucune bibliothèque native.")
        }
        guard app.supportedABIs.contains("arm64-v8a") else {
            return .incompatible(reason: "L’application n’a pas de code arm64-v8a.")
        }
        return .ready(app)
    }

    /// Reads `peakarium.json` from the given bundle.
    public static func load(bundle: Bundle = .main) -> LaunchState {
        let url = bundle.url(forResource: manifestResourceName, withExtension: "json")
        return decode(manifestData: url.flatMap { try? Data(contentsOf: $0) })
    }
}
