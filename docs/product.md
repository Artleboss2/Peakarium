# Product specification

## What Peakarium is

Peakarium runs Android apps and games on iPhone without an emulator.
The app's 64-bit ARM code runs directly on the iPhone CPU, inside a small
environment that provides only what the app needs.

The build tool turns one APK into one self-contained IPA. The user installs
that IPA with Sideloadly and opens it. Nothing else is installed, imported, or
configured on the iPhone.

The build tool includes a local upload page (`peakarium desk`) with an APK
button. It runs on the computer, listens on `127.0.0.1` only, and uses the
same one-shot build. Nothing is translated on the iPhone.

<p align="center">
  <img src="images/product-shape.svg" alt="One APK converted by the Peakarium build tool, signed with Sideloadly and installed on the iPhone 11, plus what is not in version 1" width="100%">
</p>

`app.apk` → Peakarium build tool → `Peakarium-<package>.ipa` → Sideloadly → iPhone 11.

## Why this shape

Three platform facts shape the product (sources: Apple platform security,
the public documentation of the reference projects named below):

1. **iOS runs only signed code.** A normal app cannot create executable memory
   at run time (no JIT), and it cannot make its own code pages executable.
   Every machine-code page must come from a signed file.
2. **A process may load only libraries signed by the same team.** Converted
   Android libraries must be signed with the same certificate as the app.
   The private key of that certificate is on the computer when Sideloadly
   signs the IPA; it is not on the iPhone. So conversion and signing happen at
   build time, not on the device.
3. **The iPhone 11 has an A13 chip.** It runs iOS 26, but it has Metal 3, not
   Metal 4. Peakarium must never require Metal 4, KosmicKrisp, or any A14+
   feature.

The first point is also why "just open an APK" on the iPhone is not possible
without the signing key. Peakarium removes that problem by moving the work to
the build: the IPA arrives ready to run.

## Hard constraints

- **C1 - No JIT.** No writable-and-executable memory, no debugger, no JIT
  helper, no jailbreak. Peakarium must run on a stock iPhone 11.
- **C2 - One IPA, Sideloadly only.** The user installs one IPA with Sideloadly.
  No certificate export, no companion app, no SideStore or AltStore step, no
  server.
- **C3 - No special entitlements.** The app works with the entitlements a free
  Apple ID profile gives Sideloadly.
- **C4 - Target device.** iPhone 11 (A13), iOS 26, 4 GiB RAM. Higher models
  work too, but A13 is the floor.
- **C5 - arm64-v8a only.** No 32-bit ARM, no x86, no CPU emulation.
- **C6 - Narrow runtime.** No Android boot, no launcher, no system server, no
  Play Store. Only the APIs, Java classes, and resources the target APK calls.
- **C7 - No Google Play services.** Peakarium reports them as absent. It does
  not bypass Play Integrity, anti-cheat, DRM, or license checks.
- **C8 - Clean-room.** Reference projects inform design only; no code is
  copied from them into this repository (GPL-2.0-or-later).

## First acceptance target

The first full target is Brawl Stars (Unity, IL2CPP backend, arm64-v8a) on an
iPhone 11:

- one IPA built on the computer from the APK;
- installs with Sideloadly and launches on a stock iPhone 11 running iOS 26;
- reaches the game, logs in with the path the game offers without Google Play
  services, enters a real match;
- holds **at least 30 fps** in a real match, with touch, sound, and networking;
- stays up for a 15-minute session without a crash;
- no JIT, no debugger, no extra setup.

This is a goal, not a promise. The risk register below explains why.

## Inputs and outputs

Input (build time): an APK with arm64-v8a native libraries (single APK first;
split APKs, XAPK, and OBB later). The APK stays on the computer; it is not
redistributed.

Output: `Peakarium-<package>.ipa`, self-contained: app shell, runtime, the
converted libraries, the app's assets, and `peakarium.json`.

## Not in version 1

- Java- or Kotlin-only apps that need a full Android framework (ART).
- 32-bit apps, x86 apps, and CPU emulation of any kind.
- Google Play services: Play Games, Play Billing, Google Sign-In, Maps,
  Play Integrity.
- Multiple apps at once, background services, launchers, keyboards, system
  roles.
- On-device APK import or on-device translation (needs the signing key and
  JIT; see "Why this shape"). The upload button lives on the computer, in
  `peakarium desk`.
- Device rooting, anti-cheat bypass, DRM bypass, region or payment bypass.
- An App Store release.

## Risks and unknowns

| Risk | Why it matters | When we learn |
| --- | --- | --- |
| Sideloadly re-signs nested dylibs in `Frameworks/` | Library Validation needs every loaded library signed by the app's team. Fallback: embedded `.framework` bundles or signing with the user's own certificate before install. | First device test in milestone 1. |
| Unity IL2CPP code layout | A public reference, Minato (Apache-2.0, public beta since November 2026), says Unity IL2CPP games "do not run reliably yet" because its converter refuses some libraries and some crash on start. Brawl Stars uses IL2CPP. | Probe and Unity milestones before Brawl Stars. |
| `x18` and old clang code | Older Android toolchains use `x18` as a general register; iOS reserves it. Each use needs an island. | Milestone 1: converter v0 rewrites baseline A64 `x18` uses (including PC-relative and conditional forms) and refuses branch, multi-register (including LS64 blocks and SYSP/MRRS/MSRR pairs) and unsupported thread-pointer forms (and refuses SVE/SME instructions). |
| Free Apple ID memory limit | Free profiles do not get the Increased Memory Limit entitlement. A 4 GiB iPhone 11 with a large game may be tight. | Milestone 3 measurement. |
| Login and integrity | The Android version may want Google Play Games or integrity checks. Peakarium does not bypass them; guest play or a web login must be enough. | Milestone 3. |
| Graphics translation cost | ANGLE (OpenGL ES on Metal) and MoltenVK (Vulkan on Metal) add CPU work; A13 has headroom but must be measured. | Milestone 1 (frames per second), milestone 3 (game). |
| State of the art | The closest public project, Minato, supports iPhone 15 Pro Max and newer. iPhone 11 is below its floor. Peakarium aims lower by being narrower, not by porting a full Android framework. | Milestones 1 to 3. |

## References (concepts only)

- Minato (Kisame76): native ARM64 on iPhone, signed Mach-O containers,
  Bionic/ART, ANGLE and MoltenVK. Read for platform facts; no code taken.
- Husk (Leviidev): translation layer and "play without JIT" with an imported
  certificate. Peakarium removes the certificate step by converting at build
  time.
- Twoyi: AOT of system code and a minimal kernel interface.
- SideStore, LiveContainer: signing and `dlopen` constraints on iOS.
