# Architecture

Status: specification for milestones 0 to 3. Converter v0 (`tools/converter`)
and the signing gate harness exist; paths marked "planned" do not exist yet.

## Decisions

| # | Decision | Reason |
| --- | --- | --- |
| D1 | Convert and sign Android libraries at build time, on the computer. | The signing key is only on the computer (Sideloadly). On-device conversion would need the key on the iPhone, which violates C2. |
| D2 | No CPU emulation: guest code is native arm64, rewritten where Apple's ABI differs. | Native speed, and no JIT is needed. |
| D3 | Every converted library is a signed Mach-O dylib. `dyld` maps it; our loader links it like Android's `linker64`. | iOS only runs signed code. Once `dyld` maps the signed file, our loader only writes data pages. |
| D4 | Guest libc is AOSP Bionic, built for arm64 and shipped as prebuilt guest code. A user-space Linux layer answers syscalls. | Real Android libraries expect Bionic types and behavior. Reimplementing them is riskier than shipping them. |
| D5 | Version 1 has a mini-JVM for Java glue, not ART. | Unity IL2CPP keeps game logic in native code. Only thin Java glue is needed; skipping a DEX interpreter saves time and memory. |
| D6 | Graphics use ANGLE (OpenGL ES on Metal) and MoltenVK (Vulkan on Metal). No Metal 4. | A13 supports Metal 3. KosmicKrisp and other Metal 4 paths cannot run on iPhone 11. |
| D7 | One app per process, one IPA per app. | ART and loaded libraries cannot be unloaded safely; the build tool already produces a dedicated IPA. |
| D8 | App files live in the app container; Android paths are virtual. | No root file-system image and no Android users. |
| D9 | Missing APIs are reported and refused, never faked silently. | A silent stub hides incompatibility and produces crashes far from the cause. |

## Two sides

### Build side (computer, macOS or Linux)

```
APK ──► peakarium inspect ──► plan
                                │
                                ▼
                     convert arm64 libs ──► Mach-O containers
                                │
 assets + manifest + libs ──► Peakarium.app ◄── xtool builds the Swift app
                                │
                                ▼
                     Peakarium-<package>.ipa ──► Sideloadly signs & installs
```

`peakarium` is a Python 3 command-line tool (standard library only). Today it
inspects APKs (`inspect`) and stages the milestone 1 signing-gate IPA
(`signing-gate`: convert the probe fixture, add `Frameworks/libprobe.dylib`,
and zip the xtool-built app). Heavy conversion code is the separate native
tool called by it. `peakarium build` is still planned.

Stages of `peakarium build` (planned, milestone 1):

1. **Inspect**: parse the manifest, libraries, assets, and resources.
   Refuse early with every reason at once when a library cannot be converted.
2. **Plan**: choose the launcher activity, graphics backend, and the set of
   native libraries to embed. Write `peakarium.json`.
3. **Convert**: for each arm64-v8a `.so`, rewrite the instructions that cannot
   run on iOS, lay it out for 16 KiB pages, and wrap it in a Mach-O dylib
   container. Copy imported/system libraries only if the runtime does not
   provide them.
4. **Stage**: copy the app shell and runtime (from the base app), add
   `Frameworks/` containers (loose dylibs first; embedded `.framework`
   bundles if the milestone 1 signing gate requires them), `Payload/` assets,
   and `peakarium.json`.
5. **Package**: build the shell with `xtool dev build --ipa --configuration
   release` when the shell is built from source, inject the converted payload,
   and zip the `.ipa`. The user signs with Sideloadly.

### Device side (iPhone, Darwin ABI host + Android ABI guest)

```
Peakarium.app
├── Peakarium                    SwiftUI shell + runtime (Objective-C++/C++ static libs)
├── Frameworks/
│   ├── P<lib>.dylib             converted app libraries (signed by Sideloadly)
│   └── (runtime dylibs)         ANGLE, MoltenVK, guest system containers
├── Payload/                     extracted assets and resources
└── peakarium.json               manifest written by the build tool
```

```
 SwiftUI shell ── LaunchState ──► runtime start
                                     │
        HOST WORLD (Darwin ABI)      │        GUEST WORLD (Android ABI)
        ───────────────────────      │        ─────────────────────────
        loader + linker  ◄───────────┴──────► app libraries (containers)
        Linux personality (syscalls) ◄──────► Bionic, NDK front libs
        mini-JVM host    ◄──────────────────► JNI (Unity glue)
        ANGLE / MoltenVK / CAMetalLayer ◄───► libEGL, libGLESv2, libvulkan
        AVAudioEngine    ◄──────────────────► libaaudio, libOpenSLES
        UIKit touch/IME  ◄──────────────────► input channel
        Darwin sockets   ◄──────────────────► BSD sockets
```

Guest code reaches host code only through syscall veneers and generated
front-library thunks. Host code never calls guest code on a host thread; it
posts events into guest-read channels. This keeps faults attributable and
avoids delivering a Darwin signal inside host frameworks.

## Components

### App shell (`Sources/Peakarium`, `Sources/PeakariumCore`)

- `PeakariumApp`: one window, one `LaunchState`; when
  `Frameworks/libprobe.dylib` is present it runs the milestone 1 signing gate
  and hands the `dlopen` result to `HomeView`.
- `HomeView`: shows no application, a ready application, or an incompatible
  manifest; when present it also shows the signing gate line. Later it gains
  Start, a frame-rate counter, and Quit.
- `PeakariumCore`: `EmbeddedApp` (the manifest model), `LaunchState`, schema
  checks. Platform-independent, tested with `swift test`.
- The shell never holds Android logic.

### Runtime engine (`engine/`, planned)

| Area | Path (planned) | Owns |
| --- | --- | --- |
| Loader | `engine/loader` | Android linker semantics: load groups, namespaces, symbol lookup and versions, RELA/RELR/APS2/IRELATIVE relocations, TLS, `init_array`, `dlopen`/`dlsym`/`dl_iterate_phdr`. Opens containers with `dlopen`, writes only data. |
| Syscall layer | `engine/syscall` | Memory, files and descriptors, threads/futex, signals, time, sockets, memfd/ashmem, `/proc` minimum, Android properties. Linux numbers never reach Darwin. |
| Guest system | `engine/guest` | Bionic (`libc`, `libm`, `libdl`), `ld-android`, NDK front libraries (`liblog`, `libandroid`, `libEGL`, `libGLESv2`, `libvulkan`, `libOpenSLES`, `libaaudio`, ...). Prebuilt, pinned, with provenance. |
| Mini-JVM | `engine/java` | `JNIEnv`, class and method registry, field and native-method binding, thin stand-ins for the Java framework classes Unity calls. No DEX execution. |
| Graphics | `engine/graphics` | EGL/GLES/Vulkan host bridge, `CAMetalLayer` presentation, swapchain copy, surface lifetime, GPU background gate. |
| Audio and input | `engine/media` | AAudio/OpenSL ES on `AVAudioEngine`; touch/keys/controller on UIKit. |
| Converter | `tools/converter` (build time) | Rewrites arm64 code and writes Mach-O containers. Runs on the build machine, tested on fixtures. v0 exists (milestone 1, step 1); layout in [`container-format.md`](container-format.md). |

### Library conversion (build time)

An Android `.so` and a Darwin dylib use the same instruction set, so the code
mostly stays as is. The exceptions are rewritten at fixed sites, in code
ranges that `.eh_frame` marks as functions:

- **Thread pointer**: Darwin TSD slot 6 (offset 48 from `TPIDRRO_EL0` with the
  low three bits cleared) holds a pointer to Peakarium's per-thread block:
  guest `TPIDR_EL0` at offset 0, guest `x18` at offset 8, save stack top at
  offset 16. `mrs xN, TPIDR_EL0` and `msr TPIDR_EL0, xN` become branches to
  islands that read or write the guest thread pointer in the block; `mrs xzr`
  sites become `nop`. Moves through `x18` use combined islands that move the
  value between block offsets 0 and 8.
- **Syscalls**: `svc #0` becomes a branch to an island that calls the syscall
  layer through a pointer in the container metadata and keeps Linux's error
  convention. The island preserves x16 and LR (x30), which `blr` overwrites.
- **`x18`**: on iOS the kernel clears `x18`; code that uses it as a general
  register (older NDK builds) must move each use into an island. Converter v0
  rewrites baseline A64 `x18` uses: a small island substitutes a scratch
  register for every `x18` GPR field and keeps the guest value in block offset
  8; a big island does the same with the guest SP restored first (and saves
  scratch registers in the block save area) when the instruction names an
  SP/XZR field; conditional branches test the scratch and branch to a local
  restore stub; PC-relative forms rebuild their target in the island
  (`adr`/`adrp` with `adrp`+`add`, `ldr` literal with `adrp`+`add` and an
  indirect load of the original width). `x18` uses in branch instructions,
  implicit pair/list/system-pair instructions (`casp`, `rcwcasp`, LS64,
  `sysp`/`mrrs`/`msrr`) and `TPIDRRO_EL0` accesses are refused.
  SVE and SME encodings are not decoded; any SVE/SME instruction is refused
  because the A13 does not implement them.
- **Page size**: libraries aligned for 4 KiB pages are shifted as a whole for
  16 KiB pages (guest address `V` sits at container address `V + 0x4000`).
- **Refused**: text relocations, `svc` with a non-zero immediate, `x18` uses in
  branch, multi-register and unsupported thread-pointer instructions, SVE/SME
  instruction words (not supported on the A13), writable-and-executable
  segments, missing or malformed function metadata, overlapping segments, and
  branches out of reach. The report lists every reason at once. The scan runs
  word by word inside function ranges: a literal-pool word that happens to
  decode as a rewritten instruction can be patched, and a data word that
  decodes as an `x18` use or an SVE/SME instruction can cause a false refusal.

Each rewritten site is replaced in place and branches back to the next
instruction, so other PC-relative references stay valid; PC-relative `x18`
sites rebuild their own target inside the island. The islands live in
their own RX segment (`__PEAKARIUM_TEXT`), separate from guest pages. The
container is a Mach-O dylib with room for the code-signature load command and
a metadata header in `__PEAKARIUM_DATA` (magic `PKRMACH1`, guest segment
descriptors, syscall slot). The exact layout and island sequences are in
[`container-format.md`](container-format.md).

`dyld` maps the signed pages. The loader never writes code pages; it applies
loaded-library relocations to data and resolves symbols to guest or host
libraries.

### Guest system and syscalls

- Bionic comes from pinned AOSP sources built with the Android NDK for arm64,
  with the small start-up and linker pieces it needs to run outside Android.
- The Linux personality is a user-space kernel: address-space manager (never
  returns executable memory), virtual file system and descriptor table,
  pthread-backed threads and futexes, signal translation between Darwin and
  Linux structures, sockets over Darwin, and shared memory.
- Android paths are virtual. `/data/data/<package>` maps into the app's
  container; assets come from `Payload/`; `/system` is the bundled guest
  system.

### Mini-JVM

Unity and other engines call a small set of Java classes from native code:
the player/activity object, asset and display queries, package information,
input, and a few callbacks. Version 1 implements `JNIEnv` and registers
exactly those classes, methods, and fields as host code, backed by UIKit and
the game's own container.

- Calls to unregistered Java members fail once with a clear diagnostic naming
  the class, method, and calling library.
- Android `Activity`/`NativeActivity` lifecycle events come from the SwiftUI
  session (launch, foreground, background, touch, memory warning, thermal
  state).
- Java exceptions unwind through the JNI layer; uncaught ones end the run
  with a report.
- An app whose logic needs real DEX execution (Java/Kotlin-heavy) is out of
  version 1.

### Graphics

- `libEGL` and `libGLESv2` fronts talk to ANGLE's Metal backend (OpenGL ES
  3.0). Apps that require ES 3.1 use ANGLE's Vulkan backend over MoltenVK.
- `libvulkan` answers as Android's loader does and drives MoltenVK. RGBA8
  swapchain images are copied to the BGRA8 formats MoltenVK offers. Geometry
  shaders and transform feedback are absent; apps that need them are reported
  incompatible.
- Presentation is a `CAMetalLayer` in the app's view. All GPU work is gated
  when the app is not active.
- No Metal 4 API is used. The minimum is Metal 3 on A13.

### Audio, input, storage, network

- AAudio and OpenSL ES output streams feed `AVAudioEngine` through lock-free
  ring buffers. Recording, media codecs, and video playback come after the
  first game runs.
- UIKit touches and keys become Android input events; orientation follows the
  game's request.
- Assets and game data are extracted into the app container; an
  `AAssetManager` front reads `Payload/`.
- TCP/UDP and DNS go to Darwin sockets through the syscall layer.

## Manifest contract

`peakarium.json` sits at the root of the app bundle. The build tool writes
it; the app reads it with `LaunchState.decode` and never writes it. The
normative schema is [`peakarium.schema.json`](peakarium.schema.json);
`LaunchState.decode` and its tests enforce the same rules.

```json
{
  "schemaVersion": 1,
  "packageName": "com.example.game",
  "label": "Example Game",
  "versionName": "1.2.3",
  "versionCode": 7,
  "supportedABIs": ["arm64-v8a"],
  "graphics": "angle-metal",
  "entryLibrary": "libmain.so",
  "libraries": ["libmain.so", "libunity.so"],
  "assetsDirectory": "Payload"
}
```

Rules enforced by `PeakariumCore`:

- schema version must be 1;
- `libraries` is not empty;
- `supportedABIs` contains `arm64-v8a`;
- `graphics` is `angle-metal`, `angle-vulkan`, or `moltenvk`.

An absent manifest means "base IPA, no embedded application". A manifest that
breaks a rule shows the incompatible state with its reason.

## Failure model

- The build tool refuses unsupported APKs and libraries before packaging,
  listing all reasons.
- The app refuses an unusable manifest before starting anything.
- Runtime failures end the run with a report: failing component, guest
  library, symbol or Java member, and thread. The app must never hang on a
  black screen without a state.
- No silent stubs for required behavior.

## Layout

```
Peakarium/
├── Package.swift, xtool.yml
├── Sources/Peakarium/          app shell
├── Sources/PeakariumCore/      manifest model and rules
├── Support/                    Info.plist, icon
├── Tests/PeakariumCoreTests/
├── tools/peakarium/            build-time CLI and its tests
├── tools/converter/            native converter v0 (C++20, ELF to Mach-O)
├── docs/
└── engine/                     planned runtime (milestone 1)
```
