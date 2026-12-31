# PeakariumCore tests

XCTest suite for the manifest model and `LaunchState.decode(manifestData:)`.
Each branch of the decoder maps to one test case in
[`LaunchManifestTests.swift`](LaunchManifestTests.swift).

<p align="center">
  <img src="manifest-states.svg" alt="Decision tree from manifestData to LaunchState and its six XCTest cases" width="100%">
</p>

The decoder checks the branches in order: `manifestData == nil` →
`.noApplication`; corrupt JSON, schema version other than 1, empty
`libraries`, or no `arm64-v8a` in `supportedABIs` → `.incompatible(reason:)`;
anything left over → `.ready(EmbeddedApp)`.

## Run

From the repository root on macOS:

```sh
swift test
swift test --filter LaunchManifestTests
```
