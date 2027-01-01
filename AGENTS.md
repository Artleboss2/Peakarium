# Peakarium agent guide

Peakarium runs Android APKs (arm64-v8a) on iPhone without an emulator, JIT,
jailbreak, or extra setup. Read `docs/product.md` before changing behavior and
`docs/architecture.md` before changing structure.

## Hard rules

- Never allocate or map memory that is both writable and executable at run
  time. No JIT, no debugger, no JIT helper. All guest code is converted to a
  signed container at build time.
- The deliverable is one IPA installed with Sideloadly. No entitlements, no
  certificate import, no companion app, no server.
- Target device: iPhone 11 (A13), iOS 26, arm64-v8a. Use graphics APIs that
  A13 supports (Metal 3 and earlier). Never require Metal 4.
- Build-time conversion, not on-device conversion: the signing key stays on
  the computer.
- Narrow runtime: no Android boot, no launcher, no system server, no Google
  Play services. Do not bypass integrity checks, anti-cheat, DRM, or license
  checks.
- Do not copy code from reference projects (Minato, Husk, Twoyi, LiveContainer,
  AOSP parts we do not pin, and so on). Concepts only. The repository is
  GPL-2.0-or-later; new source files carry an SPDX header.
- Documentation states current contracts and decisions. Put measurements and
  investigation notes in commit messages or local notes, not in tracked files.

## Layout

<p align="center">
  <img src="docs/images/repository-map.svg" alt="Peakarium repository map with build tools, engine v0 cores and planned runtime parts" width="100%">
</p>

- `Sources/Peakarium`: SwiftUI app shell (xtool product `Peakarium`).
- `Sources/PeakariumCore`: platform-independent model and rules.
- `Support`: `Info.plist`, app icon.
- `tools/peakarium`: Python 3 build-time CLI (standard library only).
- `tools/converter`: native C++20 build-time converter (ELF arm64 to Mach-O
  dylib containers), built with `make`; no external dependencies.
- `docs`: product, architecture, roadmap, building guide, manifest schema,
  container format.
- `engine/loader`: portable C++20 loader v0 core (container metadata, guest
  ELF parsing, linking, relocations, tests).
- `engine/syscall`: portable C++20 Linux AArch64 syscall layer v0 (memory,
  files, filesystem metadata, sockets, ioctl, polling, process identity/limits,
  signals, tests).
- `engine/guest`: portable C++20 Guest System v0 core (host-backed libc/libm
  subset, liblog, assets, EGL/GLES2 subset, AAudio and OpenSL ES fronts wired
  to the loader and syscall layer; not Bionic, not the iOS host backends).

## Checks

- `python3 -m unittest discover -s tools/peakarium/tests -t tools/peakarium`
- `make -C tools/converter test`
- `make -C engine/loader test`
- `make -C engine/syscall test`
- `make -C engine/guest test`
- On a Mac with Xcode and xtool: `xtool dev build --ipa --configuration release`
- `swift test` on macOS for `PeakariumCore`.

Do not add network calls, package managers, or new dependencies to
`tools/peakarium` without a recorded reason in `docs/architecture.md`.
