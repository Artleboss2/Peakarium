# Peakarium

Android apps and games, native on iPhone.

Peakarium runs an Android app's 64-bit ARM code directly on the iPhone CPU.
It does not emulate the CPU and does not boot Android. It rebuilds only the
environment the APK needs.

- No JIT.
- No jailbreak.
- No debugger.
- No extra app and no certificate to import.
- One IPA, installed with Sideloadly.

## Status

Milestone 0 is done: repository structure, specifications, the app shell, and
the first build-time tool (`peakarium inspect`). Milestone 1 (Probe) has
started with the build-time converter v0 (`tools/converter`): it rewrites
arm64 Android libraries into Mach-O containers and refuses unsupported input
with reasons. It is tested here but not loaded on the iPhone yet. The runtime
engine and the probe app do not exist yet, so the IPA built from this tree is
still the shell showing the Peakarium home screen.

Start with [`docs/product.md`](docs/product.md).
The design is in [`docs/architecture.md`](docs/architecture.md).
The plan is in [`docs/roadmap.md`](docs/roadmap.md).
The Mac setup is in [`docs/building.md`](docs/building.md).

## License

GPL-2.0-or-later. See [`LICENSE`](LICENSE).
