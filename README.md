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

Milestone 0: repository structure, specifications, and the first build-time
tool (`peakarium inspect`). The runtime engine is not built yet. The IPA built
from this tree is a shell and shows only the Peakarium home screen.

Start with [`docs/product.md`](docs/product.md).
The design is in [`docs/architecture.md`](docs/architecture.md).
The plan is in [`docs/roadmap.md`](docs/roadmap.md).
The Mac setup is in [`docs/building.md`](docs/building.md).

## License

GPL-2.0-or-later. See [`LICENSE`](LICENSE).
