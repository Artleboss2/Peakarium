# Peakarium

<p align="center">
  <a href="docs/roadmap.md"><img src="https://img.shields.io/badge/status-experimental-orange?style=flat-square" alt="Status: experimental"></a>
  <a href="docs/architecture.md"><img src="https://img.shields.io/badge/platform-iOS_26_%C2%B7_arm64--v8a-blue?style=flat-square" alt="Platform: iOS 26 · arm64-v8a"></a>
  <a href="docs/architecture.md"><img src="https://img.shields.io/badge/stack-Swift_6_%C2%B7_C%2B%2B20_%C2%B7_Python_3-black?style=flat-square" alt="Stack: Swift 6 · C++20 · Python 3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--2.0--or--later-lightgrey?style=flat-square" alt="License: GPL-2.0-or-later"></a>
</p>

**Android apps and games, native on iPhone.**

Peakarium runs an Android app's 64-bit ARM code directly on the iPhone CPU.
It does not emulate the CPU and does not boot Android — it rebuilds only the
environment the APK needs.

- No JIT · no jailbreak · no debugger
- No extra app and no certificate to import
- One IPA, installed with Sideloadly

## How it fits together

<p align="center">
  <img src="docs/images/peakarium-overview.svg" alt="Peakarium build-time pipeline on the computer and planned runtime on the iPhone" width="100%">
</p>

The build side runs on the computer: `APK → peakarium inspect → plan → converter v0 → IPA`.
The device side runs on the iPhone 11: `IPA → Sideloadly → Peakarium shell → runtime → converted libraries`.
Milestone 1 is active; the loader, syscall layer and guest system are still planned.

## Roadmap at a glance

<p align="center">
  <img src="docs/images/roadmap-timeline.svg" alt="Peakarium roadmap from M0 Foundation to M4 Peak" width="100%">
</p>

`M0 Foundation ✓ → M1 Probe (active) → M2 Unity IL2CPP host → M3 Brawl Stars → M4 Peak`

Every milestone ends with a check on the iPhone 11 — details in
[`docs/roadmap.md`](docs/roadmap.md).

## Repository map

<p align="center">
  <img src="docs/images/repository-map.svg" alt="Peakarium repository tree with existing folders and the planned engine" width="100%">
</p>

| Path | What lives there |
| --- | --- |
| [`Sources/Peakarium`](Sources/Peakarium) | SwiftUI app shell and home screen |
| [`Sources/PeakariumCore`](Sources/PeakariumCore) | manifest model and launch-state rules |
| [`tools/peakarium`](tools/peakarium) | Python build-time CLI (`inspect`, `signing-gate`) |
| [`tools/converter`](tools/converter) | C++20 converter v0: ELF → Mach-O container |
| [`Tests/PeakariumCoreTests`](Tests/PeakariumCoreTests) | XCTest suite and its launch-state graph |
| [`docs`](docs) | product, architecture, roadmap and container format |
| `engine/` | planned runtime: loader, syscalls, guest system, graphics |

## Run the checks

```sh
swift test                                                              # PeakariumCore (macOS)
python3 -m unittest discover -s tools/peakarium/tests -t tools/peakarium  # CLI
make -C tools/converter test                                            # converter v0 (C++20)
```

## Status

Milestone 0 is done: repository structure, specifications, the app shell, and
the first build-time tool (`peakarium inspect`). Milestone 1 (Probe) has
started with the build-time converter v0 and the signing gate harness:
`peakarium signing-gate` stages a test IPA with a converted container in
`Frameworks/`, and the shell reports whether dyld loaded it. The converter is
tested here; the signing gate still has to be built with xtool, signed with
Sideloadly and run on the iPhone 11. The runtime engine and the full probe
app do not exist yet, so the base IPA built from this tree is still the shell
showing the Peakarium home screen.

## Documentation

- [`docs/product.md`](docs/product.md) — what Peakarium is and what done means
- [`docs/architecture.md`](docs/architecture.md) — host/guest split, loader, graphics, manifest
- [`docs/roadmap.md`](docs/roadmap.md) — milestones M0 → M4 and their iPhone checks
- [`docs/container-format.md`](docs/container-format.md) — Mach-O container layout and island format
- [`docs/building.md`](docs/building.md) — Mac setup with Xcode, xtool and Sideloadly
- [`tools/converter/README.md`](tools/converter/README.md) — converter v0 pipeline, rewrites and refusals
- [`Tests/PeakariumCoreTests/README.md`](Tests/PeakariumCoreTests/README.md) — manifest test graph

## License

GPL-2.0-or-later. See [`LICENSE`](LICENSE).
