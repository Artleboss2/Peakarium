# peakarium CLI

Build-time tools that run on the computer, never on the iPhone.
Python 3 standard library only.

## Commands

```sh
cd tools/peakarium
python3 -m peakarium inspect /path/to/app.apk
python3 -m peakarium inspect /path/to/app.apk --json
```

`inspect` reads `AndroidManifest.xml` (binary XML, including UTF-16 pools and
obfuscated attribute names resolved by resource ID) and reports:

- package, version code and name, minimum and target SDK;
- application label (string values only; resource references resolve later);
- launcher activity (the `MAIN` + `LAUNCHER` activity);
- permissions and `uses-feature` entries, including `glEsVersion`;
- ABIs present, arm64-v8a libraries, asset count, and whether the APK carries
  arm64-v8a code.

## Tests

From the repository root:

```sh
python3 -m unittest discover -s tools/peakarium/tests -t tools/peakarium
```

Tests build their own binary manifests and APK zip files; no APK is needed.

## Not here yet

- `build`: convert libraries, assemble the IPA (`docs/roadmap.md`, milestone 1).
- `resources.arsc`: resolve label and icon references.
- Split APKs and OBB files.
