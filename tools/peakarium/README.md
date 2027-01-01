# peakarium CLI

Build-time tools that run on the computer, never on the iPhone.
Python 3 standard library only.

<p align="center">
  <img src="../../docs/images/cli-flow.svg" alt="peakarium CLI flows: inspect reads an APK, signing-gate stages the probe test IPA, build converts an APK into an unsigned IPA, and desk serves a loopback upload page that runs the same build" width="100%">
</p>

`app.apk → inspect → manifest and native facts` · `libprobe.so + Peakarium.app → signing-gate → Peakarium-signing-gate.ipa` · `app.apk + Peakarium.app → build → Peakarium-<package>.ipa` · `app.apk → desk (local page) → build → Peakarium-<package>.ipa`

## Commands

```sh
cd tools/peakarium
python3 -m peakarium inspect /path/to/app.apk
python3 -m peakarium inspect /path/to/app.apk --json
python3 -m peakarium signing-gate
python3 -m peakarium build /path/to/app.apk --entry-library libmain.so
python3 -m peakarium desk
```

`inspect` reads `AndroidManifest.xml` (binary XML, including UTF-16 pools and
obfuscated attribute names resolved by resource ID) and reports:

- package, version code and name, minimum and target SDK;
- application label (literal text, or a resource reference resolved from
  `resources.arsc`);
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
`PKRMACH1` metadata), stages the probe inside a copy of `xtool/Peakarium.app`,
and writes `xtool/Peakarium-signing-gate.ipa`. The IPA is unsigned; Sideloadly
signs it for the iPhone 11 test. Two layouts are available with `--layout`:
`loose` (default) adds `Frameworks/libprobe.dylib`; `framework` adds
`Frameworks/libprobe.framework/libprobe` plus a framework `Info.plist` as the
Sideloadly fallback. The shell tries the loose path first, then the framework
path. Override paths with `--app`, `--fixture`, `--converter`, and `--output`;
`--layout` selects the packaging. The shell shows the `dlopen` result on its
home screen; see `docs/building.md` for the Mac steps.

## Build

`build` turns an arm64-v8a APK into one unsigned IPA using a prebuilt
xtool app bundle and the converter:

```sh
PYTHONPATH=tools/peakarium python3 -m peakarium build /path/to/app.apk \
  --entry-library libmain.so
```

It inspects the APK, resolves the application label (literal text, or from
`resources.arsc`), plans `peakarium.json`, converts every arm64-v8a `.so`
to `Frameworks/<name>.dylib` (collecting every converter refusal), verifies
each container, copies the app bundle with its existing `Frameworks/`,
extracts `assets/` into `Payload/`, writes `peakarium.json` (graphics
backend from `--graphics`, default `angle-metal`), and zips the unsigned
IPA. Defaults: `--app xtool/Peakarium.app`, `--converter
tools/converter/build/peakarium-converter`, `--output
xtool/Peakarium-<package>.ipa`. It refuses APKs without a package or arm64
code, and APKs whose label is missing or cannot be resolved. `entryLibrary`
stays null unless `--entry-library` is given.

The label reader handles UTF-8 and UTF-16 string pools, default
configurations, locale fallback, dense / 16-bit-offset / sparse type entries,
standard and compact simple entries, and reference chains up to 8. It reads
only the application label; icons and other resources are not resolved yet.

## Desk (local upload page)

`desk` serves a local page with an APK upload button. It runs the same build
as `peakarium build` and gives a download link for the unsigned IPA:

<p align="center">
  <img src="../../docs/images/desk-preview.png" alt="Page locale Peakarium desk : bouton Choisir l’APK, zone de dépôt, bouton Créer l’IPA et étapes jusqu’à Sideloadly" width="100%">
</p>

```sh
PYTHONPATH=tools/peakarium python3 -m peakarium desk
```

It opens `http://127.0.0.1:8765/` (use `--no-open` to skip the browser). Choose
or drop an APK, click **Créer l’IPA**, follow the job, then download
`Peakarium-<package>.ipa`. The IPA is unsigned; sign it with Sideloadly to
install it on the iPhone 11.

- The page binds to `127.0.0.1` only. It adds no dependency and makes no
  external network call: uploaded files, jobs and IPAs stay on the computer.
- It needs the same `--app` bundle and `--converter` as `build`; the page
  shows a warning with the missing path if either is absent.
- Options: `--app`, `--converter`, `--entry-library`, `--output-dir` (default
  `xtool`), `--graphics`, `--port` (default `8765`), `--no-open`.
- Runtime limit: the engine is not wired into the app yet. The installed IPA
  shows the ready application (with the resolved label) on the home screen
  but cannot start it yet.
- One build converts the whole app once. Nothing is translated on the
  iPhone, and the IPA can be shared; each person signs it with their own
  Apple account in Sideloadly.
- A bad APK or a failed converter shows the error in the page and writes no
  IPA.

## Tests

From the repository root:

```sh
python3 -m unittest discover -s tools/peakarium/tests -t tools/peakarium
```

Tests build their own binary manifests, `resources.arsc` tables, APK zip
files, fake app bundles, Mach-O containers and loopback desk servers; no APK,
Mac or iPhone is needed.

## Not here yet

- `resources.arsc`: icon and other resource references (the build resolves
  only the application label).
- Split APKs and OBB files.
- Building the xtool app shell from `build` or `desk`: v0 takes a prebuilt
  `--app`.
- Wiring the engine cores into the app so an embedded app can start.
