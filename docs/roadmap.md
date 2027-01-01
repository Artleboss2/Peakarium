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

Status: started. Converter v0 exists in `tools/converter` (C++20, `make`,
tests). It reads an AArch64 `ET_DYN` shared object, finds function ranges in
`.eh_frame` and the symbol tables, rewrites every `mrs`/`msr TPIDR_EL0`, moves
between `TPIDR_EL0` and `x18`, `svc #0` and baseline A64 `x18` general-register
use (small, big, conditional and PC-relative islands) into per-site islands
in a separate RX segment, refuses text relocations, malformed metadata,
unsupported `svc` immediates, missing function ranges, `x18` uses in branch,
multi-register and unsupported thread-pointer instructions, and SVE/SME
instructions (not supported on the A13) with all reasons at once, and writes
the Mach-O dylib container v0 (`docs/container-format.md`). It is tested on
this machine, including two real clang/ld.lld fixtures and a real `x18` fixture;
it has not been loaded on the iPhone yet. The signing gate harness exists
(`peakarium signing-gate` stages a test IPA with a converted container in
`Frameworks/`, and the shell reports the `dlopen` result on screen); the Mac
build, Sideloadly signing and iPhone 11 run are still to be done. New on the
build machine: `peakarium build <apk>` inspects, plans, converts every
arm64-v8a library, stages `Frameworks/` + `Payload/` + `peakarium.json` and
packages an unsigned IPA against a prebuilt xtool app bundle; the loader v0
core (`engine/loader`, C++20, tests) and the Linux syscall layer v0 core
(`engine/syscall`, C++20, tests) cover container parsing, symbol/version
linking, AArch64 relocations, anonymous memory, virtual files, futexes,
clocks, process identity/credentials/limits and signals v0, sockets v0 (IPv4/IPv6 stream and
datagram sockets, AF_UNIX socketpair, sendmsg/recvmsg without ancillary
data), descriptor ioctl v0 (FIOCLEX/FIONCLEX, FIONBIO, FIONREAD),
filesystem lifecycle and metadata v0 (pipe2, mknodat/symlinkat/linkat,
chdir/fchdir, statfs/fstatfs, truncate/ftruncate/fallocate, mode/owner/time
metadata, flock, sync/fsync/fdatasync, umask), ppoll/pselect6/epoll v0
polling, process identity/credentials/groups/resource limits/rusage/times v0,
and signals v0 (actions, masks, pending set, kill/tkill/tgkill/sigqueueinfo,
synchronous handler delivery, sigsuspend/sigtimedwait, sigaltstack metadata).
`peakarium build` also resolves the
application label from `resources.arsc`, and a local `peakarium desk` page
provides an APK upload button that runs the same one-shot build on the
computer. Still missing: the completed signing gate
check, iOS integration of the loader and syscall cores (dyld mapping, TSD
slot 6, syscall helper, runtime start), guest system v0, and the probe app
pipeline.

Work:

1. Converter v0 (native tool): read ELF arm64, rewrite `TPIDR_EL0`, `svc`,
   `x18`, align to 16 KiB, write Mach-O dylib containers; refuse the rest
   with reasons. Unit tests on small assembled fixtures for each rewrite and
   each refusal. Done for `TPIDR_EL0`, moves through `x18`, `svc #0` and
   baseline A64 `x18` rewriting (SVE/SME words are refused as unsupported).
   The signing gate harness is in place; run it on the iPhone 11 next.
2. Signing gate: build the probe IPA, install with Sideloadly on the iPhone
   11, confirm the app loads a converted container from `Frameworks/` with
   no JIT and no certificate import. If Sideloadly does not re-sign nested
   dylibs correctly, fix the packaging before writing more code. Harness:
   `peakarium signing-gate` stages the test IPA and the shell reports the
   `dlopen` result; `docs/building.md` has the Mac steps. This check is still
   open until it runs on the iPhone 11.
3. Loader v0 and syscall layer v0: memory, files, threads, futex, clocks,
   signals enough for the probe and Bionic.    Host-tested v0 cores exist in
   `engine/loader` and `engine/syscall` (the socket v0 core covers IPv4/IPv6
   stream and datagram sockets, AF_UNIX socketpair, and sendmsg/recvmsg iovecs
   without ancillary data; descriptor ioctl v0 covers close-on-exec,
   non-blocking mode and read-ahead counts; filesystem lifecycle and metadata
   v0 covers pipes, nodes/links, working directory, statfs, truncation and
   allocation, mode/owner/time changes, flock, sync and umask; ppoll, pselect6
   and epoll v0 cover polling; process identity/credentials/limits and
   signals v0 cover credentials, groups, rlimits/rusage/times, signal actions,
   masks, pending delivery with synchronous handlers and sigsuspend/
   sigtimedwait; the iOS integration and full signal semantics (guest
   sigframes/rt_sigreturn, real alternate stack switching, async interruption
   of blocking waits) remain open).
4. Guest system v0: Bionic prebuilt; `liblog`, `libandroid`, EGL/GLES fronts;
   ANGLE built for iOS with Metal; `CAMetalLayer` host view; AAudio/OpenSL
   stub for the tone.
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
