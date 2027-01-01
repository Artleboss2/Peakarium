# Building and installing on the Mac (xtool + Sideloadly)

What this tree builds today: the Peakarium shell IPA with its home screen,
the milestone 1 signing gate harness, and unsigned IPAs from an APK with the
build command or the local `peakarium desk` upload page. Converter v0
(`tools/converter`) turns the probe fixture or an APK's arm64-v8a libraries
into Mach-O containers; `peakarium signing-gate` adds the probe container to
`Frameworks/` in the xtool-built app and zips a test IPA, and the shell reports
whether `dlopen` loaded it. `--layout loose` (default) stages
`Frameworks/libprobe.dylib`; `--layout framework` stages
`Frameworks/libprobe.framework/libprobe` with a framework `Info.plist` as the
Sideloadly fallback. `peakarium build <apk>` resolves the application label
from `resources.arsc`, stages converted libraries, `assets/` and
`peakarium.json` and zips an unsigned IPA against a prebuilt app bundle. The
runtime engine cores (`engine/loader`, `engine/syscall` with memory, files,
filesystem metadata, sockets, ioctl, polling, process identity/limits and
signals v0, and the portable Guest System v0 core in `engine/guest`) are tested
on the build machine but not yet wired into the app; the Guest System v0 core
is not Bionic and its iOS host backends (ANGLE/Metal, `CAMetalLayer`,
`AVAudioEngine`) are still to do, and the full probe app does not exist yet.
The signing gate still has to be built, signed with Sideloadly, and checked on
the iPhone 11 as described below.

<p align="center">
  <img src="images/building-flow.svg" alt="Five steps: prepare the Mac, clone and check, build the shell, stage the signing gate IPA, and check on the iPhone 11" width="100%">
</p>

`Prepare → clone + check → build shell → signing gate → Sideloadly → iPhone check`

## Preview the home screen before building

Before building, check what the shell will show. The interactive preview
[`ui-preview.html`](ui-preview.html) reproduces `HomeView.swift` for all nine
screen states: each launch state (no application, ready app, incompatible
manifest) with no signing-gate line, a loaded gate, or a failed gate. It works
in a browser without Xcode and includes layout guides for safe areas and
margins.

<p align="center">
  <img src="images/ui-preview.png" alt="Peakarium home screen preview in nine iPhone 11 states: three launch states, each with no signing gate, a loaded gate, or a failed gate" width="100%">
</p>

This is an HTML preview, not a capture of the compiled app. The real screen
uses SF Pro Rounded; the preview embeds Nunito for a constant rendering on any
computer.

## One thing about xtool and Xcode

On macOS, xtool does not remove the need for the iOS SDK and the Swift
toolchain. Install Xcode 27.x, launch it once, accept its terms, and keep it
closed afterwards. xtool drives SwiftPM itself; you never open a project in
Xcode. On Linux, xtool needs the Swift 6.4 toolchain and an `Xcode.xip`
download instead.

Expected versions: Xcode 27.1 (or newer), Swift 6.4, xtool 1.27.0. This tree was verified with xtool 1.27.0; xtool 2.x has not been verified yet.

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

# 5. Loader, syscall and Guest System v0 cores (C++20, no Xcode needed)
make -C engine/loader test
make -C engine/syscall test
make -C engine/guest test

# 6. Build the shell IPA
xtool dev build --ipa --configuration release
```

Step 6 writes the IPA to `xtool/Peakarium.ipa` (the command prints the
path). With xtool 1.27.0 it does not leave an `xtool/Peakarium.app` bundle
behind; extract the app from the IPA when a later command needs the bundle
(see below). The build is unsigned; that is expected. `Package.swift` must
keep `Peakarium` as a `.library` product with a `.target`: xtool refuses
executable products and targets.

## Build the signing gate IPA (milestone 1, step 2)

The signing gate proves one thing before the loader is written: Sideloadly
re-signs nested dylibs in `Frameworks/`. Build the shell, convert the probe
fixture, stage the container and package an unsigned IPA:

```sh
# 1. Build the converter and the shell app
make -C tools/converter
xtool dev build --ipa --configuration release

# 2. Extract the app bundle from the IPA (xtool 1.27.0 leaves only the IPA)
rm -rf /tmp/peakarium-app
mkdir -p /tmp/peakarium-app
unzip -q xtool/Peakarium.ipa -d /tmp/peakarium-app

# 3. Stage the probe container and package the signing gate IPA (loose layout)
PYTHONPATH=tools/peakarium python3 -m peakarium signing-gate \
  --app /tmp/peakarium-app/Payload/Peakarium.app

# Fallback if Sideloadly refuses the loose dylib: framework layout
PYTHONPATH=tools/peakarium python3 -m peakarium signing-gate \
  --app /tmp/peakarium-app/Payload/Peakarium.app \
  --layout framework --output xtool/Peakarium-signing-gate-framework.ipa
```

The command defaults to `xtool/Peakarium.app` (pass `--app` when xtool only
wrote the IPA) and writes `xtool/Peakarium-signing-gate.ipa`. It runs
`tools/converter/build/peakarium-converter convert` on
`tools/converter/tests/fixtures/libprobe.so`, checks the Mach-O container
(arm64, iOS, no writable-and-executable segment, `PKRMACH1` metadata), copies
the app bundle, stages the probe, and zips `Payload/Peakarium.app`. It does not
sign the IPA. `--layout loose` (default) adds `Frameworks/libprobe.dylib`;
`--layout framework` adds `Frameworks/libprobe.framework/libprobe` and its
`Info.plist` (executable `libprobe`, package type `FMWK`). Override the paths
with `--app`, `--fixture`, `--converter`, and `--output`.

The IPA contains no manifest, so the shell still shows its base home screen.
The shell looks for `Frameworks/libprobe.dylib` first, then
`Frameworks/libprobe.framework/libprobe`; the `Signing gate` line on the screen
reports the `dlopen` result after Sideloadly signs and installs it (see the
steps below).

## Build an APK into an IPA (milestone 1, step 5)

`peakarium build` turns an arm64-v8a APK into an unsigned IPA using the
prebuilt app bundle and converter:

```sh
# 1. Build the converter and the shell app
make -C tools/converter
xtool dev build --ipa --configuration release

# 2. Extract the app bundle from the IPA
rm -rf /tmp/peakarium-app
mkdir -p /tmp/peakarium-app
unzip -q xtool/Peakarium.ipa -d /tmp/peakarium-app

# 3. Inspect, plan, convert, stage and package
PYTHONPATH=tools/peakarium python3 -m peakarium build /path/to/app.apk \
  --entry-library libmain.so \
  --app /tmp/peakarium-app/Payload/Peakarium.app
```

Defaults: `--app xtool/Peakarium.app` (pass the extracted
`Payload/Peakarium.app` when xtool only wrote the IPA), `--converter
tools/converter/build/peakarium-converter`, `--output
xtool/Peakarium-<package>.ipa`, `--graphics angle-metal` (`angle-vulkan` and
`moltenvk` are also accepted). Each arm64-v8a `.so` becomes
`Frameworks/<name>.dylib`; APK `assets/` go to `Payload/` inside the app
bundle; the command writes `peakarium.json` at the bundle root. The IPA is
unsigned; Sideloadly signs it like the other IPAs.

To use the local upload button instead of the command line, run:

```sh
PYTHONPATH=tools/peakarium python3 -m peakarium desk
```

<p align="center">
  <img src="images/desk-preview.png" alt="Page locale Peakarium desk : bouton Choisir l’APK, zone de dépôt et bouton Créer l’IPA" width="100%">
</p>

It opens `http://127.0.0.1:8765/` (pass `--no-open` to skip opening the
browser). Choose or drop an APK, click **Créer l’IPA**, then download the
finished IPA from the page. The page binds to loopback only and warns if the
app bundle or converter is missing. It runs the same build as the command
above; `--app`, `--converter`, `--entry-library`, `--output-dir`,
`--graphics` and `--port` change its options and port.

v0 limits: the application label may be literal text or a resource reference
resolved from `resources.arsc` (default configuration first, locale
fallback); icons and other resource references are not handled yet;
`entryLibrary` is null unless `--entry-library` names one of the APK
libraries; split APKs and OBB are not handled. The runtime is not wired yet,
so the installed app shows the ready application on the home screen but
cannot start it.

## Install with Sideloadly

1. Connect the iPhone 11, unlock it, and tap **Trust** on **Trust This
   Computer**.
2. Open Sideloadly. Drag `xtool/Peakarium.ipa` into the window; for the
   signing gate, drag `xtool/Peakarium-signing-gate.ipa` instead.
3. Enter your Apple ID. A free account is enough. Start.
4. First launch only: enable **Developer Mode** (Settings > Privacy &
   Security > Developer Mode), reboot if iOS asks.
5. First launch only: trust the developer in Settings > General > VPN &
   Device Management.
6. Open Peakarium. It must show the Peakarium home screen with "Aucune
   application embarquée" and no crash. For the signing gate IPA, the
   `Signing gate` line must say `Conteneur chargé depuis Frameworks/`.

Free Apple ID limits: the app stops opening after 7 days (Sideloadly signs it
again), at most 3 sideloaded apps on the device, and no Increased Memory
Limit entitlement. Peakarium is built to need none of it.

## Assumption to check in milestone 1: Sideloadly and nested code

The converted Android libraries live in `Frameworks/`, and iOS allows loading
them only if they are signed with the same certificate as the app. The signing gate IPA tests this assumption directly: its home screen says
`Conteneur chargé depuis Frameworks/` when Sideloadly re-signed the staged
probe and `dlopen` loaded it. This check is still open until it runs on the
iPhone 11.

If the line says `Chargement refusé — ...` with a code-signature error and the
IPA was staged with the default `--layout loose`, stage the fallback with
`--layout framework` and reinstall it. That layout ships the probe as an
embedded `.framework` bundle (`Frameworks/libprobe.framework/libprobe` with an
`Info.plist`), the form iOS and Sideloadly handle by default. If the framework
layout is also refused, sign the IPA with your own certificate before
installing. The packaging tool owns the choice; nothing changes on the iPhone.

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
- `peakarium signing-gate` says the app bundle is missing: run
  `xtool dev build --ipa --configuration release` first, extract
  `xtool/Peakarium.ipa` (for example with
  `unzip -q xtool/Peakarium.ipa -d /tmp/peakarium-app`), and pass
  `--app /tmp/peakarium-app/Payload/Peakarium.app`.
- `peakarium signing-gate` says the converter binary is missing: run
  `make -C tools/converter`.
- The `Signing gate` line says `Chargement refusé`: read the dyld message. A
  code-signature error with the loose layout means Sideloadly did not re-sign
  the nested dylib; try `--layout framework` as described above.
