// Scan (spec §10.6.2). #/scan → choose what to scan; #/scan/:id → live progress, then results.
import { call, on } from "../api.js";
import { startScan, scanPickedFiles } from "../actions.js";
import { html, raw, fmt, toast, confirmDialog } from "../util.js";

export async function render(main, [id]) {
  if (!id) return renderChooser(main);
  const scanId = Number(id);
  const { scan } = await call("get_scan", scanId, "all");
  if (!scan || scan.error) {
    main.innerHTML = html`<h1 class="display">Scan not found</h1>`;
    return;
  }
  if (scan.status === "running") return renderRunning(main, scanId);
  return renderResults(main, scanId, "needs_action");
}

function renderChooser(main) {
  main.innerHTML = html`
    <section class="header">
      <h1 class="display">What should we scan?</h1>
      <div class="side">
        <div class="text">
          <h2 class="section-title">Scan types</h2>
          <p class="body-text muted">Quick checks the places downloads land. Full checks every fixed drive and takes a while.
            You can also drop files anywhere on this window.</p>
        </div>
        <div class="actions">
          <button class="pill primary" type="button" data-kind="quick"><span class="ms" aria-hidden="true">radar</span>Quick scan</button>
          <button class="pill secondary" type="button" data-kind="full">Full scan</button>
        </div>
      </div>
    </section>
    <section class="grid two">
      <button class="card" type="button" id="folder" style="text-align:left">
        <div class="card-title">Scan a folder<span class="sub">Pick any folder on this PC</span></div>
        <span class="ms" aria-hidden="true">chevron_right</span>
      </button>
      <button class="card" type="button" id="files" style="text-align:left">
        <div class="card-title">Scan files<span class="sub">Pick one or more files</span></div>
        <span class="ms" aria-hidden="true">upload</span>
      </button>
    </section>`;
  main.querySelectorAll("[data-kind]").forEach((b) => b.addEventListener("click", () => startScan(b.dataset.kind)));
  main.querySelector("#files").addEventListener("click", scanPickedFiles);
  main.querySelector("#folder").addEventListener("click", async () => {
    const folder = await call("pick_folder");
    if (folder) startScan("custom", folder);
  });
}

function renderRunning(main, scanId) {
  main.innerHTML = html`
    <section class="header">
      <div style="flex:1;min-width:0;display:flex;flex-direction:column;gap:var(--s-4)">
        <h1 class="display tn" id="headline" aria-live="polite">Scanning…</h1>
        <p class="path" id="current">&nbsp;</p>
        <div class="progress" role="progressbar" aria-label="Scan progress" aria-valuemin="0" aria-valuemax="100" id="bar"><span></span></div>
      </div>
      <div class="actions"><button class="pill secondary" type="button" id="cancel">Cancel</button></div>
    </section>
    <section class="grid four" id="live">${raw(statCards({ malicious: 0, suspicious: 0, clean: 0, skipped: 0 }))}</section>`;

  const headline = main.querySelector("#headline");
  const current = main.querySelector("#current");
  const bar = main.querySelector("#bar");
  main.querySelector("#cancel").addEventListener("click", (e) => {
    e.currentTarget.disabled = true;
    call("cancel_scan", scanId);
  });

  const offProgress = on("onScanProgress", (p) => {
    if (p.scan_id !== scanId) return;
    headline.textContent = `Scanning… ${fmt.int(p.scanned)} of ${fmt.int(p.total)}`;
    current.textContent = p.current || " ";
    const pct = p.total ? Math.round((p.scanned / p.total) * 100) : 0;
    bar.firstElementChild.style.width = `${pct}%`;
    bar.setAttribute("aria-valuenow", pct);
  });
  const offDone = on("onScanDone", (p) => {
    if (p.scan_id !== scanId) return;
    renderResults(main, scanId, "needs_action");
  });
  return () => { offProgress(); offDone(); };
}

async function renderResults(main, scanId, filter) {
  const { scan, rows } = await call("get_scan", scanId, filter);
  const found = scan.malicious + scan.suspicious;
  const headline = scan.status === "cancelled" ? "Scan cancelled"
    : found ? `${found} ${found === 1 ? "threat" : "threats"} found` : "No threats found";
  const total = scan.files_scanned;

  main.innerHTML = html`
    <section class="header">
      <h1 class="display">${headline}</h1>
      <div class="side">
        <div class="text">
          <h2 class="section-title">${cap(scan.kind)} scan${scan.started_at && scan.finished_at ? " · " + duration(scan) : ""}</h2>
          <p class="body-text muted">${found
            ? "Nothing has been deleted. Quarantine locks files so they can’t run, and you can restore them later"
            : `${fmt.int(total)} files checked by every layer. Nothing needs your attention`}</p>
        </div>
        <div class="actions">
          ${raw(found
            ? html`<button class="pill primary" type="button" id="qall"><span class="ms" aria-hidden="true">shield_lock</span>Quarantine all</button>`
            : html`<a class="pill primary" href="#/dashboard">Done</a>`)}
          <button class="pill secondary" type="button" id="export"><span class="ms" aria-hidden="true">download</span>Export report</button>
        </div>
      </div>
    </section>

    <div class="grid four">${raw(statCards(scan))}</div>

    <section class="card" aria-label="${filter === "needs_action" ? "Files that need action" : "Scanned files"}">
      <div class="card-head" style="align-items:center;flex-wrap:wrap">
        <div class="card-title">${TITLES[filter]}<span class="sub tn">${fmt.int(rows.length)} of ${fmt.int(total)} files</span></div>
        <div class="seg" role="tablist" aria-label="Filter">
          ${raw(Object.entries(TABS).map(([k, l]) =>
            html`<button type="button" role="tab" data-filter="${k}" aria-selected="${k === filter}">${l}</button>`).join(""))}
        </div>
      </div>
      <div class="divider"></div>
      ${raw(rows.length ? resultTable(rows) : html`<p class="body-text muted">${filter === "needs_action" ? "No files need action." : "Nothing here."}</p>`)}
    </section>`;

  main.querySelectorAll("[data-filter]").forEach((b) =>
    b.addEventListener("click", () => renderResults(main, scanId, b.dataset.filter)));

  main.querySelector("#qall")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const { rows: flagged } = await call("get_scan", scanId, "needs_action");
    const ids = flagged.filter((r) => !r.quarantined && !r.allowed).map((r) => r.id);
    if (!ids.length) { toast("Nothing left to quarantine: flagged files are locked away or marked safe", "shield_lock", { label: "View", href: "#/quarantine" }); return; }
    const ok = await confirmDialog({
      title: `Quarantine ${ids.length} ${ids.length === 1 ? "file" : "files"}?`,
      body: "Each file is encrypted into the vault and removed from its folder, so it can’t run. You can restore any of them from the Quarantine screen.",
      confirm: "Quarantine all", icon: "shield_lock",
    });
    if (!ok) return;
    btn.disabled = true;
    const res = await call("quarantine", ids);
    if (res.failed?.length) {
      toast(`${res.done.length} locked, ${res.failed.length} failed (${res.failed[0].name}: ${res.failed[0].error})`);
    } else {
      toast(`${res.done.length} ${res.done.length === 1 ? "file" : "files"} locked in quarantine`, "shield_lock", { label: "View", href: "#/quarantine" });
    }
    renderResults(main, scanId, filter);
  });
  main.querySelector("#export").addEventListener("click", async () => {
    const res = await call("export_report", scanId);
    if (res.error) toast(`Couldn't export: ${res.error}`);
    else if (!res.cancelled) toast(`Report saved to ${res.html}`, "download");
  });
}

const TABS = { needs_action: "Needs action", clean: "Clean", all: "All" };
const TITLES = { needs_action: "Needs action", clean: "Clean files", all: "All files" };
const VERDICT_DOT = { malicious: "var(--threat)", suspicious: "var(--suspicious)", clean: "var(--clean)", skipped: "var(--line)" };

const cap = (s) => (s === "files" ? "File" : s ? s[0].toUpperCase() + s.slice(1) : "");

function duration(scan) {
  const s = Math.max(0, Math.round((new Date(scan.finished_at) - new Date(scan.started_at)) / 1000));
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

function statCards(s) {
  const scanned = s.files_scanned ?? (s.malicious + s.suspicious + s.clean + s.skipped);
  const card = (title, sub, n, { dark = false, chip = "", chipClass = "" } = {}) => html`
    <section class="card ${dark ? "dark" : ""}">
      <div class="card-title">${title}<span class="sub">${sub}</span></div>
      <div class="figure"><span class="big">${fmt.int(n)}</span>${raw(chip && n ? html`<span class="chip ${chipClass}">${chip}</span>` : "")}</div>
    </section>`;
  return [
    card("Scanned", s.skipped ? `${fmt.int(s.skipped)} skipped` : "All files", scanned),
    card("Malicious", "Act now", s.malicious, { dark: true, chip: "high risk", chipClass: "pink" }),
    card("Suspicious", "Your call", s.suspicious, { chip: "check" }),
    card("Clean", "No action", s.clean),
  ].join("");
}

function folderOf(path) {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts.slice(-3, -1).join("\\") || parts.slice(0, -1).join("\\");
}

function resultTable(rows) {
  return html`<div class="table-wrap"><table>
    <thead><tr><th>File</th><th>Verdict</th><th>Caught by</th><th style="width:200px">ML score</th>
      <th><span class="sr-only">Actions</span></th></tr></thead>
    <tbody>${raw(rows.map((r) => {
      const flagged = r.verdict === "malicious" || r.verdict === "suspicious";
      return html`<tr>
      <td>${raw(flagged ? html`<a class="file" href="#/threat/${r.id}">${r.name}</a>` : html`<span class="file" style="font-weight:500">${r.name}</span>`)}
        <div class="where-sub" title="${r.path}">${folderOf(r.path)}</div></td>
      <td><span class="vdot"><span class="dot" style="background:${r.quarantined ? "var(--quarantined)" : VERDICT_DOT[r.verdict]}"></span>${r.quarantined ? "Quarantined" : r.allowed ? "Marked safe" : r.verdict[0].toUpperCase() + r.verdict.slice(1)}</span></td>
      <td style="color:var(--slate)">${r.caught_by || "—"}</td>
      <td>${raw(r.ml_score == null
        ? html`<span class="muted">${r.ml_note || "Not a PE file"}</span>`
        : html`<div class="score"><div class="track"><div class="fill ${r.verdict === "malicious" ? "" : "soft"}" style="width:${Math.round(r.ml_score * 100)}%"></div></div><span class="val">${r.ml_score.toFixed(2)}</span></div>`)}</td>
      <td class="num">${raw(flagged
        ? html`<a class="pill row" href="#/threat/${r.id}">${r.verdict === "malicious" ? "Details" : "Review"}<span class="ms" aria-hidden="true">chevron_right</span></a>` : "")}</td>
    </tr>`;
    }).join(""))}</tbody>
  </table></div>`;
}
