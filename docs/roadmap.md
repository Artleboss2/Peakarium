# Roadmap

Each milestone ends with a check on the iPhone 11. A crash or a black screen
is a failure, not a rough edge.

<p align="center">
  <img src="images/roadmap-timeline.svg" alt="Roadmap from M0 Foundation to M4 Peak, with milestone 1 active" width="100%">
</p>

`M0 Foundation ✓ → M1 Probe (active) → M2 Unity IL2CPP host → M3 Brawl Stars → M4 Peak`

## Milestone 0 - Foundation (done)

What exists now:

- the Kernarium tree is removed; the repository is Peakarium only;
- the xtool SwiftPM app shell sources for one IPA: brand home screen and
  icon, with three states (no app, ready app, incompatible manifest);
- `PeakariumCore` manifest model with tests;
- `peakarium inspect`: reads binary `AndroidManifest.xml` (UTF-8 and UTF-16
  pools, obfuscated attribute names by resource ID), SDK levels, permissions,
  features, launcher, ABIs, arm64 libraries, assets; CLI with text and JSON
  output and tests;
- these specifications and the Mac build guide.

Checks: the Python tests and the `PeakariumCore` tests pass here; on the
Mac, the shell builds with xtool and opens on the iPhone 11 after Sideloadly
signs it. It shows "Aucune application embarquée".

## Milestone 1 - Probe: converted native code on iPhone

Goal: prove the whole chain on the smallest possible native app before adding
Android breadth. A self-built "Peakarium Probe" (NDK, arm64, no Java logic)
draws a rotating colored triangle with OpenGL ES 2, plays a short tone, logs
one line, and reacts to touch.

Status: started. Build-time tools and runtime cores v0 (loader, syscall, Guest
System core) exist on main; iOS host integration and the iPhone signing gate
check are still open.

Converter v0 exists in `tools/converter` (C++20, `make`, tests). It reads an
AArch64 `ET_DYN` shared object, finds function ranges in `.eh_frame` and the
symbol tables, rewrites every `mrs`/`msr TPIDR_EL0`, moves between
`TPIDR_EL0` and `x18`, `svc #0` and baseline A64 `x18` general-register use
(small, big, conditional and PC-relative islands) into per-site islands in a
separate RX segment, refuses text relocations, malformed metadata, unsupported
`svc` immediates, missing function ranges, `x18` uses in branch,
multi-register and unsupported thread-pointer instructions, and SVE/SME
instructions (not supported on the A13) with all reasons at once, and writes
the Mach-O dylib container v0 (`docs/container-format.md`). It is tested on
this machine, including two real clang/ld.lld fixtures and a real `x18`
fixture; it has not been loaded on the iPhone yet.

`peakarium build <apk>` resolves the application label from `resources.arsc`,
inspects, plans, converts every arm64-v8a library, stages `Frameworks/` +
`Payload/` + `peakarium.json` and packages an unsigned IPA against a prebuilt
xtool app bundle. `peakarium desk` serves the same one-shot build from a local
loopback upload page. `peakarium signing-gate` stages a test IPA with a
converted container in `Frameworks/libprobe.dylib` by default, or as
`Frameworks/libprobe.framework/libprobe` (`--layout framework`, with a
framework `Info.plist`) as the Sideloadly fallback, and the shell reports the
`dlopen` result on screen; the Mac build, Sideloadly signing and iPhone 11 run
are still to be done.

The portable loader v0 core (`engine/loader`) and Linux syscall layer v0 core
(`engine/syscall`) are C++20 with tests on the build machine, not yet wired
into the xtool app or run on the iPhone. Loader v0 parses container metadata,
guest ELF tables, symbol versions and data relocations including APS2 packed
relocations. Syscall v0 covers anonymous memory, virtual files and
descriptors, filesystem lifecycle and metadata, sockets (IPv4/IPv6 and AF_UNIX
socketpair, sendmsg/recvmsg without ancillary data), descriptor ioctl
(FIOCLEX/FIONCLEX, FIONBIO, FIONREAD), ppoll/pselect6/epoll polling, futexes,
clocks, process identity/credentials/groups/resource limits, rusage, times and
getcpu, `prctl` state, and signals v0 (actions, masks, queued pending records
with realtime FIFO and payloads, kill/tkill/tgkill/sigqueueinfo,
sigsuspend/sigtimedwait, sigaltstack metadata, synchronous handler delivery,
terminated/stopped state).

The portable Guest System v0 core (`engine/guest`) is also C++20 with tests on
the build machine. It wires the loader and syscall layer to host-backed fronts
for a narrow libc/libm set, `liblog`, `AAssetManager` assets over a host
directory, an EGL 1.4/GLES2 subset for the triangle, AAudio (blocking PCM
I16/float output) and OpenSL ES (engine, output mix and Android simple buffer
queue player). It is not AOSP Bionic, and the iOS host backends
(ANGLE/Metal, `CAMetalLayer`, `AVAudioEngine`) are not written yet.
Documented open areas: the completed signing gate check, iOS integration of
the loader, syscall and guest cores (dyld mapping, TSD slot 6, syscall helper,
runtime start), Bionic prebuilt and host backends, and the probe app pipeline.
The feature inventory and documented v0 limits are in `docs/architecture.md`.

Work:

1. Converter v0 (native tool): read ELF arm64, rewrite `TPIDR_EL0`, `svc`,
   `x18`, align to 16 KiB, write Mach-O dylib containers; refuse the rest
   with reasons. Unit tests on small assembled fixtures for each rewrite and
   each refusal. Done for `TPIDR_EL0`, moves through `x18`, `svc #0` and
   baseline A64 `x18` rewriting (SVE/SME words are refused as unsupported).
   The signing gate harness is in place with `loose` and `framework`
   packaging layouts; run it on the iPhone 11 next.
2. Signing gate: build the probe IPA, install with Sideloadly on the iPhone
   11, confirm the app loads a converted container from `Frameworks/` with
   no JIT and no certificate import. If Sideloadly does not re-sign nested
   dylibs correctly, fix the packaging before writing more code. Harness:
   `peakarium signing-gate` stages the test IPA with `--layout loose`
   (`Frameworks/libprobe.dylib`, default) or `--layout framework`
   (`Frameworks/libprobe.framework/libprobe`), and the shell tries both paths
   and reports the `dlopen` result; `docs/building.md` has the Mac steps.
   This check is still open until it runs on the iPhone 11.
3. Loader v0 and syscall layer v0: memory, files, threads, futex, clocks,
   signals enough for the probe and Bionic. Host-tested v0 cores exist in
   `engine/loader` and `engine/syscall`; the syscall v0 inventory and its
   documented limits are in `docs/architecture.md`. Remaining: iOS integration
   and full signal semantics (guest sigframes/rt_sigreturn, real alternate
   stack switching, asynchronous interruption of blocking waits), plus
   enforcing resource limits beyond `RLIMIT_NOFILE`.
4. Guest system v0: portable C++20 core with host-backed libc/libm subset,
   `liblog`, `libandroid` assets, EGL/GLES2 subset, AAudio and OpenSL ES fronts
   exists in `engine/guest` and is wired to the loader and syscall layer.
   Remaining: Bionic prebuilt (AOSP arm64), ANGLE built for iOS with Metal,
   `CAMetalLayer` host view, `AVAudioEngine` host audio and iOS wiring.
5. `peakarium build`: convert, stage, package the probe IPA. The build-time
   APK pipeline exists (`peakarium build <apk>` and the local `peakarium desk`
   upload page write an unsigned IPA with converted libraries, assets and
   `peakarium.json`); the probe app itself (triangle, tone, touch) and its
   runtime wiring are still to do.

Checks on the iPhone 11:

- IPA installs with Sideloadly; opens with no helper, no debugger, no extra
  entitlement;
- triangle renders at 60 fps, touch changes a color, tone plays;
- 5 minutes without a crash; host memory and temperature reported.

Stop condition: if any part of the chain cannot work without JIT or extra
setup, record it and redesign before milestone 2.

## Milestone 2 - Unity IL2CPP host

Goal: a self-built Unity IL2CPP project (2D scene, sprite, touch input,
sound) runs.

Work:

- mini-JVM: `JNIEnv`, class registry, Unity player/activity stand-ins, native
  method registration, exceptions;
- `NativeActivity`/activity lifecycle, input channel, orientation;
- OpenGL ES through ANGLE and/or Vulkan through MoltenVK, chosen per app;
- audio through AAudio/OpenSL ES and `AVAudioEngine`;
- assets through `AAssetManager`; file storage mapping;
- build tool resolves the icon from `resources.arsc` (application label
  resolution exists); split APK support if the target needs it.

Checks: the sample starts, draws, accepts touch, plays sound at 60 fps for
10 minutes on the iPhone 11.

## Milestone 3 - Brawl Stars

Goal: build an IPA from the Brawl Stars APK and reach the acceptance target in
`docs/product.md`.

Work, driven by observed failures rather than guesses:

- complete the NDK surface the game links against (networking, crypto, zip,
  media if needed);
- converter coverage for every library in the APK; each refusal fixed or
  reported;
- login path without Google Play services; web content if the game requires
  it;
- performance: frame pacing, shader compile stalls, startup time, memory
  ceiling under the free-profile limit;
- diagnostics: one report per failure with library and symbol names.

Checks on the iPhone 11:

- installs with Sideloadly, starts, reaches a real match;
- at least 30 fps sustained in a match; measure and keep the numbers in the
  milestone report (not in tracked docs);
- touch, sound, network work; 15-minute session without a crash.

If an integrity check or anti-cheat refuses the environment, Peakarium stops
there and reports it. No bypass.

## Milestone 4 - Peak

- start time and idle memory reduced; shader cache prepared during launch;
- overlay: frame rate, Quit, orientation, logs;
- crash screen with a readable report and a feedback export;
- polish of the home screen and of the existing app icon (the Andarium look
  the author liked, rebuilt for Peakarium);
- second game as a portability check.
