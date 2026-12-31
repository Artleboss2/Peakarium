# Building and installing on the Mac (xtool + Sideloadly)

What this tree builds today: the Peakarium shell IPA with the home screen
(milestone 0). Milestone 1 has started with the build-time converter v0
(`tools/converter`), which builds and passes its tests on this machine; the
runtime engine and the probe app do not exist yet. Use the shell IPA to
validate the toolchain and install flow on the iPhone 11; the first IPA with
real native code arrives later in milestone 1 (`docs/roadmap.md`).

## One thing about xtool and Xcode

On macOS, xtool does not remove the need for the iOS SDK and the Swift
toolchain. Install Xcode 27.x, launch it once, accept its terms, and keep it
closed afterwards. xtool drives SwiftPM itself; you never open a project in
Xcode. On Linux, xtool needs the Swift 6.4 toolchain and an `Xcode.xip`
download instead.

Expected versions: Xcode 27.1 (or newer), Swift 6.4, xtool 2.x.

## What to prepare on the Mac

1. **Xcode 27.1** with the iOS 27 SDK.
   Check: `xcrun -sdk iphoneos --show-sdk-path` and `swift --version`.
2. **xtool**:
   ```sh
   brew install xtool-org/tap/xtool
   xtool --help
   ```
   No Apple login is needed for our build: `xtool dev build --ipa` does not
   pass `--sign`, so Sideloadly does the signing. Run `xtool setup` only if
   xtool asks for initial configuration (for example a missing SDK setup).
   If it asks you to log in, pick Password with any Apple ID (works with a
   free account); xtool uses that login only for its own `--sign` and
   install features. Credentials go only to Apple.
3. **Python 3** (macOS has it; `python3 --version`). Standard library only.
4. **Sideloadly** from https://sideloadly.io on the Mac.
5. **iPhone 11** on iOS 26.x, USB cable, Developer Mode available.

## Get the code

The Peakarium repository is https://github.com/Artleboss2/Peakarium.

```sh
git clone https://github.com/Artleboss2/Peakarium.git
cd Peakarium
```

The bundle ID is `com.peakarium.app` in `xtool.yml`. Change it there if you
want another one.

## Check the tools

```sh
# 1. Build-time inspector tests (no Xcode needed)
python3 -m unittest discover -s tools/peakarium/tests -t tools/peakarium

# 2. Look at a real APK (for example the Brawl Stars APK)
cd tools/peakarium
python3 -m peakarium inspect /path/to/brawl-stars.apk
cd ../..

# 3. Core model tests (macOS Swift toolchain)
swift test

# 4. Converter v0: build and test (clang++ from the Command Line Tools)
make -C tools/converter test

# 5. Build the shell IPA
xtool dev build --ipa --configuration release
```

Step 5 writes the app to `xtool/Peakarium.app` and the IPA to
`xtool/Peakarium.ipa` (the command prints the path). The build is unsigned;
that is expected.

## Install with Sideloadly

1. Connect the iPhone 11, unlock it, and tap **Trust** on **Trust This
   Computer**.
2. Open Sideloadly. Drag `xtool/Peakarium.ipa` into the window.
3. Enter your Apple ID. A free account is enough. Start.
4. First launch only: enable **Developer Mode** (Settings > Privacy &
   Security > Developer Mode), reboot if iOS asks.
5. First launch only: trust the developer in Settings > General > VPN &
   Device Management.
6. Open Peakarium. It must show the Peakarium home screen with "Aucune
   application embarquée" and no crash.

Free Apple ID limits: the app stops opening after 7 days (Sideloadly signs it
again), at most 3 sideloaded apps on the device, and no Increased Memory
Limit entitlement. Peakarium is built to need none of it.

## Assumption to check in milestone 1: Sideloadly and nested code

The converted Android libraries will live in `Frameworks/`, and iOS allows
loading them only if they are signed with the same certificate as the app.
The working assumption is that Sideloadly re-signs nested code in
`Frameworks/` along with the app. This is not verified yet; milestone 1
checks it first on the iPhone 11.

Fallbacks if Sideloadly leaves a nested dylib unsigned: ship each converted
library as an embedded `.framework` bundle (the form iOS and Sideloadly
handle by default), or sign the IPA with your own certificate before
installing. The packaging tool owns the choice; nothing changes on the
iPhone.

## What is not needed

- No jailbreak, no TrollStore, no SideStore or AltStore, no StikDebug, no
  JIT enabler.
- No certificate export or import inside the app.
- No entitlements file in `xtool.yml`.

## Troubleshooting

- `xtool` cannot find the SDK: open Xcode once, check
  `xcrun -sdk iphoneos --show-sdk-path`, re-run `xtool setup`.
- iPhone refuses the app: check Developer Mode and the VPN & Device
  Management trust step.
- An APK shows "incompatible - no arm64-v8a library": that APK is 32-bit
  only or lacks native code; Peakarium cannot run it.
