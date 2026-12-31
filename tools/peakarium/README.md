# peakarium CLI

Build-time tools that run on the computer, never on the iPhone.
Python 3 standard library only.

<p align="center">
  <img src="../../docs/images/cli-flow.svg" alt="peakarium CLI flows: inspect reads an APK, signing-gate converts the probe fixture and stages an unsigned test IPA" width="100%">
</p>

`app.apk → inspect → manifest and native facts` · `libprobe.so + Peakarium.app → signing-gate → Peakarium-signing-gate.ipa`

## Commands

```sh
cd tools/peakarium
python3 -m peakarium inspect /path/to/app.apk
python3 -m peakarium inspect /path/to/app.apk --json
python3 -m peakarium signing-gate
```

`inspect` reads `AndroidManifest.xml` (binary XML, including UTF-16 pools and
obfuscated attribute names resolved by resource ID) and reports:

- package, version code and name, minimum and target SDK;
- application label (string values only; resource references resolve later);
- launcher activity (the `MAIN` + `LAUNCHER` activity);
- permissions and `uses-feature` entries, including `glEsVersion`;
- ABIs present, arm64-v8a libraries, asset count, and whether the APK carries
  arm64-v8a code.

## Signing gate

`signing-gate` stages the milestone 1 signing-gate IPA from an xtool-built
app bundle. From the repository root (or `cd tools/peakarium` first; defaults
are anchored at the repository root):

```sh
PYTHONPATH=tools/peakarium python3 -m peakarium signing-gate
```

It runs the converter on `tools/converter/tests/fixtures/libprobe.so`, checks
the Mach-O container (arm64 iOS dylib, no writable-and-executable segment,
`PKRMACH1` metadata), adds it at `Frameworks/libprobe.dylib` inside a copy of
`xtool/Peakarium.app`, and writes `xtool/Peakarium-signing-gate.ipa`. The IPA
is unsigned; Sideloadly signs it for the iPhone 11 test. Override paths with
`--app`, `--fixture`, `--converter`, and `--output`. The shell shows the
`dlopen` result on its home screen; see `docs/building.md` for the Mac steps.

## Tests

From the repository root:

```sh
python3 -m unittest discover -s tools/peakarium/tests -t tools/peakarium
```

Tests build their own binary manifests, APK zip files, fake app bundles and
Mach-O containers; no APK, Mac or iPhone is needed.

## Not here yet

- `build`: convert libraries, assemble the IPA (`docs/roadmap.md`, milestone 1).
- `resources.arsc`: resolve label and icon references.
- Split APKs and OBB files.
