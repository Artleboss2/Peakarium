# SPDX-License-Identifier: GPL-2.0-or-later
"""Embedded HTML page served by the local Peakarium desk."""

DESK_HTML = """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Peakarium · Conversion APK → IPA</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #050b09;
    --panel: #0c1713;
    --line: rgba(190, 232, 216, .14);
    --line-strong: rgba(190, 232, 216, .28);
    --text: #eef7f3;
    --muted: #91a79d;
    --green: #38e6a8;
    --red: #ff736b;
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body {
    margin: 0;
    min-height: 100vh;
    background:
      radial-gradient(1000px 520px at 85% -10%, rgba(56, 230, 168, .12), transparent 65%),
      radial-gradient(800px 500px at -5% 110%, rgba(255, 173, 77, .07), transparent 60%),
      var(--bg);
    color: var(--text);
    font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  .wrap { width: min(1100px, calc(100% - 40px)); margin: 0 auto; padding: 38px 0 46px; }
  .top { display: flex; align-items: flex-start; justify-content: space-between; gap: 24px; margin-bottom: 30px; }
  .brand { display: flex; gap: 16px; align-items: center; }
  .mark {
    width: 54px; height: 54px; flex: none; border-radius: 15px;
    display: grid; place-items: center;
    background: linear-gradient(145deg, #27d9b6 0%, #42a9f2 100%);
    box-shadow: 0 10px 30px rgba(56, 230, 168, .22);
  }
  .mark svg { width: 26px; height: 26px; display: block; }
  .eyebrow { margin: 0 0 4px; color: var(--green); font-size: 12px; font-weight: 800; letter-spacing: .13em; text-transform: uppercase; }
  h1 { margin: 0; font-size: clamp(26px, 4vw, 38px); line-height: 1.12; letter-spacing: -.02em; }
  .pill {
    flex: none; border: 1px solid var(--line); border-radius: 999px;
    padding: 8px 14px; font-size: 13px; color: var(--muted); white-space: nowrap;
    background: rgba(12, 23, 19, .7);
  }
  .grid { display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, .85fr); gap: 20px; align-items: start; }
  .card {
    background: linear-gradient(180deg, rgba(16, 30, 25, .92), rgba(12, 23, 19, .92));
    border: 1px solid var(--line); border-radius: 20px; padding: 24px;
    box-shadow: 0 20px 50px rgba(0, 0, 0, .25);
  }
  .card + .card { margin-top: 20px; }
  h2 { margin: 0 0 8px; font-size: 20px; letter-spacing: -.01em; }
  .hint { margin: 0 0 18px; color: var(--muted); font-size: 14px; }
  .sr-only {
    position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
  }
  .dropzone {
    display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px;
    min-height: 190px; padding: 24px; text-align: center; cursor: pointer;
    border: 1.5px dashed var(--line-strong); border-radius: 16px;
    background: rgba(5, 11, 9, .45);
    transition: border-color .15s ease, background .15s ease, transform .15s ease;
  }
  .dropzone:hover, .dropzone.drag { border-color: var(--green); background: rgba(56, 230, 168, .07); }
  .dropzone.drag { transform: scale(1.005); }
  #apkFile:focus-visible + .dropzone { outline: 2px solid var(--green); outline-offset: 3px; }
  .drop-icon {
    width: 48px; height: 48px; border-radius: 14px; display: grid; place-items: center;
    background: rgba(56, 230, 168, .12); color: var(--green); margin-bottom: 6px;
  }
  .drop-icon svg { width: 24px; height: 24px; display: block; }
  .dz-title { font-weight: 700; font-size: 17px; }
  .dz-sub { color: var(--muted); font-size: 14px; }
  .dz-sub strong { color: var(--green); font-weight: 700; }
  .file-row {
    display: flex; align-items: center; justify-content: space-between; gap: 14px;
    margin-top: 14px; padding: 12px 14px; border: 1px solid var(--line);
    border-radius: 13px; background: rgba(5, 11, 9, .45);
  }
  .file-name { margin: 0; font-weight: 700; word-break: break-all; }
  .file-sub { margin: 2px 0 0; color: var(--muted); font-size: 13px; }
  .primary, .ghost {
    appearance: none; border-radius: 12px; font: inherit; font-weight: 700; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 10px;
    text-decoration: none; transition: opacity .15s ease, transform .15s ease, background .15s ease;
  }
  .primary {
    width: 100%; margin-top: 16px; padding: 13px 18px; border: 0;
    color: #04241c; background: linear-gradient(135deg, #49edbe, #31c9e8);
    box-shadow: 0 10px 26px rgba(56, 230, 168, .2);
  }
  .primary:hover:not(:disabled) { transform: translateY(-1px); }
  .primary:disabled { opacity: .45; cursor: not-allowed; box-shadow: none; }
  .ghost {
    border: 1px solid var(--line-strong); background: transparent; color: var(--text);
    padding: 8px 12px; font-size: 13px; white-space: nowrap;
  }
  .ghost:hover { background: rgba(190, 232, 216, .08); }
  .result .primary { margin-top: 14px; }
  .result .ghost { width: 100%; margin-top: 10px; }
  .status { min-height: 22px; margin: 12px 2px 0; color: var(--muted); font-size: 14px; }
  .warnings { margin: 0 0 16px; padding: 12px 14px; border-radius: 12px; border: 1px solid rgba(255, 173, 77, .35); background: rgba(255, 173, 77, .08); color: #ffd7a3; font-size: 13.5px; }
  .warnings p { margin: 0; }
  .warnings p + p { margin-top: 8px; }
  .spinner {
    width: 16px; height: 16px; border-radius: 50%;
    border: 2px solid rgba(4, 36, 28, .3); border-top-color: #04241c;
    animation: spin .8s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .result.error { border-color: rgba(255, 115, 107, .4); }
  .result.done { border-color: rgba(56, 230, 168, .4); }
  .result h2 { display: flex; align-items: center; gap: 9px; }
  .result-dot { width: 9px; height: 9px; border-radius: 50%; background: var(--green); flex: none; }
  .result.error .result-dot { background: var(--red); }
  .result-message { margin: 0 0 12px; color: var(--muted); font-size: 14px; word-break: break-word; white-space: pre-wrap; }
  .facts { margin: 0; display: grid; grid-template-columns: auto 1fr; gap: 7px 14px; font-size: 14px; }
  .facts dt { color: var(--muted); }
  .facts dd { margin: 0; font-weight: 600; word-break: break-word; }
  .next-step, .runtime-limit { margin: 13px 0 0; padding: 11px 13px; border-radius: 11px; background: rgba(255, 173, 77, .09); border: 1px solid rgba(255, 173, 77, .25); color: #ffd7a3; font-size: 13.5px; }
  .runtime-limit { margin-top: 10px; }
  .how ol { margin: 10px 0 14px; padding-left: 20px; color: var(--muted); font-size: 14px; }
  .how li + li { margin-top: 6px; }
  .how strong { color: var(--text); }
  .config-info { margin: 12px 0 0; color: var(--muted); font-size: 12.5px; word-break: break-all; }
  footer { margin-top: 24px; color: var(--muted); font-size: 12.5px; display: flex; flex-wrap: wrap; gap: 8px 18px; justify-content: space-between; }
  @media (max-width: 820px) {
    .wrap { width: min(100% - 26px, 640px); padding-top: 24px; }
    .top { flex-direction: column; gap: 14px; }
    .grid { grid-template-columns: 1fr; }
    .card { padding: 20px; border-radius: 17px; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="mark" aria-hidden="true">
        <svg viewBox="0 0 32 32" fill="none"><path d="M16 5 28 26H4L16 5Z" fill="#04241c"/><path d="m16 12 5.5 9.6h-11L16 12Z" fill="#38e6a8"/></svg>
      </div>
      <div>
        <p class="eyebrow">Peakarium · Build local</p>
        <h1>Un APK, un IPA, une seule conversion.</h1>
      </div>
    </div>
    <span class="pill">iPhone 11 · iOS 26 · arm64-v8a</span>
  </header>

  <main class="grid">
    <section class="card" aria-labelledby="upload-title">
      <h2 id="upload-title">Choisir l’APK</h2>
      <p class="hint">Le fichier reste sur cet ordinateur. Peakarium convertit toutes les bibliothèques une fois, au build.</p>
      <div id="configWarnings" class="warnings" role="alert" hidden></div>
      <input id="apkFile" class="sr-only" type="file" accept=".apk,application/vnd.android.package-archive">
      <label class="dropzone" id="dropZone" for="apkFile">
        <span class="drop-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4"/><path d="m7 9 5-5 5 5"/><path d="M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>
        </span>
        <span class="dz-title">Déposez votre APK ici</span>
        <span class="dz-sub">ou <strong>choisissez un fichier</strong> — APK arm64-v8a</span>
      </label>
      <div id="fileRow" class="file-row" hidden>
        <div>
          <p id="fileName" class="file-name"></p>
          <p id="fileSize" class="file-sub"></p>
        </div>
        <button type="button" id="clearFile" class="ghost">Retirer</button>
      </div>
      <button type="button" id="convertBtn" class="primary" disabled>
        <span id="spinner" class="spinner" aria-hidden="true" hidden></span>
        <span id="convertLabel">Créer l’IPA</span>
      </button>
      <p id="uploadStatus" class="status" role="status" aria-live="polite"></p>
    </section>

    <div>
      <section id="resultCard" class="card result" aria-live="polite" hidden>
        <h2><span class="result-dot" aria-hidden="true"></span><span id="resultTitle"></span></h2>
        <p id="resultMessage" class="result-message"></p>
        <dl id="resultFacts" class="facts" hidden></dl>
        <p id="nextStep" class="next-step" hidden>Ouvrez ce fichier dans Sideloadly pour le signer et l’installer sur l’iPhone 11.</p>
        <a id="downloadLink" class="primary" download hidden>Télécharger l’IPA</a>
        <button type="button" id="newBuild" class="ghost" hidden>Convertir un autre APK</button>
      </section>

      <section class="card how" aria-labelledby="how-title">
        <h2 id="how-title">Comment ça marche</h2>
        <ol>
          <li><strong>Conversion complète sur l’ordinateur.</strong> Les bibliothèques arm64-v8a, les assets et le manifeste sont réunis dans un seul IPA.</li>
          <li><strong>Signature avec Sideloadly.</strong> L’IPA produit n’est pas signé : Sideloadly le signe avec votre compte Apple.</li>
          <li><strong>Installation sur l’iPhone 11.</strong> Un seul IPA, sans JIT ni réglage sur le téléphone.</li>
        </ol>
        <p class="hint" style="margin-bottom:0">La conversion est définitive : rien n’est traduit sur l’iPhone. Pour partager l’IPA, chaque personne la signe avec son propre compte Apple.</p>
        <p class="runtime-limit">Limite actuelle : le runtime n’est pas encore branché. L’IPA s’installe et affiche l’application prête sur l’écran d’accueil, mais ne lance pas encore le jeu.</p>
        <p id="configInfo" class="config-info"></p>
      </section>
    </div>
  </main>

  <footer>
    <span>Peakarium · outil local, aucune donnée envoyée sur Internet.</span>
    <span>L’IPA n’est pas signé ici.</span>
  </footer>
</div>

<script>
(() => {
  const $ = (id) => document.getElementById(id);
  const apkFile = $("apkFile");
  const dropZone = $("dropZone");
  const fileRow = $("fileRow");
  const fileName = $("fileName");
  const fileSize = $("fileSize");
  const clearFile = $("clearFile");
  const convertBtn = $("convertBtn");
  const spinner = $("spinner");
  const convertLabel = $("convertLabel");
  const uploadStatus = $("uploadStatus");
  const configWarnings = $("configWarnings");
  const configInfo = $("configInfo");
  const resultCard = $("resultCard");
  const resultTitle = $("resultTitle");
  const resultMessage = $("resultMessage");
  const resultFacts = $("resultFacts");
  const nextStep = $("nextStep");
  const downloadLink = $("downloadLink");
  const newBuild = $("newBuild");

  let selectedFile = null;
  let currentJob = null;
  let pollTimer = null;
  let pollStart = 0;

  function formatBytes(bytes) {
    let value = Number(bytes) || 0;
    const units = ["o", "Ko", "Mo", "Go"];
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return (unit === 0 ? Math.round(value) : value.toFixed(value >= 10 ? 1 : 2)) + " " + units[unit];
  }

  function formatElapsed(ms) {
    const total = Math.max(0, Math.floor(ms / 1000));
    const minutes = String(Math.floor(total / 60)).padStart(2, "0");
    const seconds = String(total % 60).padStart(2, "0");
    return minutes + ":" + seconds;
  }

  async function api(url, options) {
    const response = await fetch(url, options);
    let data = {};
    try { data = await response.json(); } catch (_) {}
    if (!response.ok) {
      throw new Error(data.error || ("Erreur HTTP " + response.status));
    }
    return data;
  }

  function hideResult() {
    resultCard.hidden = true;
    resultCard.classList.remove("done", "error");
  }

  function setBusy(busy) {
    convertBtn.disabled = busy || !selectedFile;
    clearFile.disabled = busy;
    apkFile.disabled = busy;
    spinner.hidden = !busy;
    convertLabel.textContent = busy ? "Conversion en cours…" : "Créer l’IPA";
  }

  function setSelected(file) {
    if (!file) return;
    selectedFile = file;
    fileName.textContent = file.name;
    fileSize.textContent = formatBytes(file.size);
    fileRow.hidden = false;
    convertBtn.disabled = false;
    uploadStatus.textContent = "";
    hideResult();
  }

  function clearSelection() {
    selectedFile = null;
    apkFile.value = "";
    fileRow.hidden = true;
    convertBtn.disabled = true;
    uploadStatus.textContent = "";
    hideResult();
  }

  apkFile.addEventListener("change", () => setSelected(apkFile.files[0]));
  clearFile.addEventListener("click", clearSelection);
  newBuild.addEventListener("click", clearSelection);

  ["dragenter", "dragover"].forEach((name) => {
    dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      if (!apkFile.disabled) dropZone.classList.add("drag");
    });
  });
  ["dragleave", "drop"].forEach((name) => {
    dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      dropZone.classList.remove("drag");
    });
  });
  dropZone.addEventListener("drop", (event) => {
    if (apkFile.disabled) return;
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) setSelected(file);
  });
  window.addEventListener("dragover", (event) => event.preventDefault());
  window.addEventListener("drop", (event) => event.preventDefault());

  function stopPolling() {
    if (pollTimer !== null) { clearInterval(pollTimer); pollTimer = null; }
  }

  function showError(message) {
    hideResult();
    resultCard.classList.add("error");
    resultTitle.textContent = "La conversion n’a pas abouti";
    resultMessage.textContent = message;
    resultFacts.hidden = true;
    resultFacts.replaceChildren();
    nextStep.hidden = true;
    downloadLink.hidden = true;
    downloadLink.removeAttribute("href");
    newBuild.hidden = false;
    resultCard.hidden = false;
  }

  function showDone(job) {
    hideResult();
    resultCard.classList.add("done");
    resultTitle.textContent = "IPA prêt à signer";
    resultMessage.textContent = "La conversion est terminée. Le fichier est complet et prêt à être signé. Le runtime n’est pas encore branché : l’app installée affiche l’application prête mais ne la lance pas encore.";
    resultFacts.replaceChildren();
    const report = job.report || {};
    const rows = [
      ["Fichier", report.fileName || ""],
      ["Paquet", report.package || ""],
      ["Bibliothèques", String(report.libraryCount ?? 0) + " convertie(s)"],
      ["Assets", String(report.assetCount ?? 0) + " fichier(s)"],
      ["Taille", formatBytes(report.outputSize || 0)],
    ];
    for (const [label, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value;
      resultFacts.append(dt, dd);
    }
    resultFacts.hidden = false;
    nextStep.hidden = false;
    downloadLink.href = job.downloadUrl;
    downloadLink.setAttribute("download", report.fileName || "Peakarium.ipa");
    downloadLink.hidden = false;
    newBuild.hidden = false;
    resultCard.hidden = false;
  }

  async function poll() {
    if (!currentJob) return;
    try {
      const job = await api("/api/jobs/" + encodeURIComponent(currentJob));
      if (job.state === "running") {
        uploadStatus.textContent = (job.message || "Conversion en cours…") + " · " + formatElapsed(Date.now() - pollStart);
        return;
      }
      stopPolling();
      setBusy(false);
      uploadStatus.textContent = job.state === "done" ? "Terminé." : "";
      if (job.state === "done") showDone(job); else showError(job.message || "Erreur inconnue.");
    } catch (error) {
      stopPolling();
      setBusy(false);
      uploadStatus.textContent = "";
      showError(error.message);
    }
  }

  convertBtn.addEventListener("click", async () => {
    if (!selectedFile) return;
    setBusy(true);
    hideResult();
    uploadStatus.textContent = "Envoi de l’APK…";
    try {
      const job = await api("/api/build", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Peakarium-Filename": encodeURIComponent(selectedFile.name),
        },
        body: selectedFile,
      });
      currentJob = job.jobId;
      pollStart = Date.now();
      pollTimer = setInterval(poll, 700);
      poll();
    } catch (error) {
      setBusy(false);
      uploadStatus.textContent = "";
      showError(error.message);
    }
  });

  async function loadConfig() {
    try {
      const config = await api("/api/config");
      let info = "Sortie : " + config.outputDir;
      if (config.entryLibrary) info += " · Entrée : " + config.entryLibrary;
      configInfo.textContent = info;
      const problems = [];
      if (!config.appReady) {
        problems.push("App shell introuvable : " + config.app + ". Construisez-le avec xtool dev build --ipa --configuration release.");
      }
      if (!config.converterReady) {
        problems.push("Convertisseur introuvable : " + config.converter + ". Lancez make -C tools/converter.");
      }
      if (problems.length) {
        configWarnings.replaceChildren();
        for (const problem of problems) {
          const p = document.createElement("p");
          p.textContent = problem;
          configWarnings.append(p);
        }
        configWarnings.hidden = false;
      } else {
        configWarnings.hidden = true;
      }
    } catch (error) {
      configInfo.textContent = "";
    }
  }
  loadConfig();
})();
</script>
</body>
</html>
"""
