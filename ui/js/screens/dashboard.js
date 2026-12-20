// Dashboard (spec §10.6.1): status headline, week chart, detection/false-alarm cards, verdicts, layer strip.
import { call } from "../api.js";
import { startScan, scanPickedFiles } from "../actions.js";
import { html, raw, fmt } from "../util.js";

// Order and colours as drawn on the canvas (Palette board): clean, AI reviewed, quarantined, malicious.
const VERDICTS = [
  { key: "clean", label: "Clean", color: "var(--clean)" },
  { key: "suspicious", label: "Suspicious", color: "var(--ai)" },
  { key: "quarantined", label: "Quarantined", color: "var(--quarantined)" },
  { key: "malicious", label: "Malicious", color: "var(--malicious-chip)" },
];

export async function render(main) {
  const d = await call("get_dashboard");
  const last = d.last_scan;
  const weekTotal = d.week.reduce((a, b) => a + b.count, 0);
  const peak = Math.max(...d.week.map((w) => w.count), 0);

  const headline = !last ? "Run your first scan"
    : d.protected ? "Your device is protected" : "Protection is limited";
  const lastText = !last ? "No scans yet. A quick scan checks Downloads, Desktop, Documents and Temp."
    : `${cap(last.kind)} scan · ${fmt.ago(last.finished_at)} · ${fmt.int(last.files_scanned)} files, ${
      (last.malicious + last.suspicious) ? `${last.malicious + last.suspicious} flagged` : "no threats"}`;

  const t1 = d.detection.tpr_at_1fpr;
  main.innerHTML = html`
    <section class="header">
      <h1 class="display">${headline}</h1>
      <div class="side">
        <div class="text">
          <h2 class="section-title">${last ? "Last scan" : "Get started"}</h2>
          <p class="body-text muted">${lastText}</p>
        </div>
        <div class="actions">
          <button class="pill primary" type="button" id="quick"><span class="ms" aria-hidden="true">radar</span>Quick scan</button>
          <button class="pill secondary" type="button" id="file"><span class="ms" aria-hidden="true">upload</span>Scan a file</button>
        </div>
      </div>
    </section>

    <div class="grid two">
      <section class="card hero span-rows-2" aria-label="Scans this week">
        <div class="panel">
          <div class="card-title lg">Files scanned<span class="sub">${fmt.day(d.week[0].date)} ↔ ${fmt.day(d.week[6].date)}</span></div>
          <div class="bars" role="img" aria-label="${weekAria(d.week)}">
            ${raw(d.week.map((w) => bar(w, peak)).join(""))}
          </div>
        </div>
        <div class="stats">
          ${raw(stat("Last scan", last ? fmt.ago(last.finished_at) : "Never"))}
          ${raw(stat("Files checked", fmt.int(weekTotal)))}
          ${raw(stat("Blocked", fmt.int(d.verdicts.malicious)))}
        </div>
      </section>

      <div class="grid two">
        <section class="card" aria-label="Detection rate">
          <div class="card-title">Detection<span class="sub">ML, test set</span></div>
          <div class="figure">
            <span class="big">${t1 ? fmt.pct(t1) + "%" : "—"}</span>
            <span class="chip">${t1 ? "at 1% FPR" : "not evaluated"}</span>
          </div>
        </section>
        <section class="card" aria-label="False alarms">
          <div class="card-title">False alarms<span class="sub">Benign flagged</span></div>
          <div class="figure">
            <span class="big">${fmt.pct(d.detection.false_alarm_rate)}%</span>
            <span class="chip">${d.detection.calibrated ? "target" : "uncalibrated"}</span>
          </div>
        </section>
      </div>

      ${raw(verdictCard(d.verdicts))}
    </div>

    ${raw(layerStrip(d.layers))}
  `;

  main.querySelector("#quick").addEventListener("click", () => startScan("quick"));
  main.querySelector("#file").addEventListener("click", scanPickedFiles);
}

const cap = (s) => (s === "files" ? "File" : s ? s[0].toUpperCase() + s.slice(1) : "");

function bar(w, peak) {
  const h = peak ? Math.max(3, Math.round((w.count / peak) * 92)) : 3;
  const isPeak = peak > 0 && w.count === peak;
  return html`<div class="bar" style="height:${h}%" title="${fmt.day(w.date)}: ${fmt.int(w.count)} files">
    ${raw(isPeak ? html`<span class="chip tn">${fmt.int(w.count)}</span>` : "")}
  </div>`;
}

const weekAria = (week) => "Files scanned per day: " + week.map((w) => `${fmt.day(w.date)} ${w.count}`).join(", ");

const stat = (label, value) => html`<div class="stat"><span class="label">${label}</span><span class="value">${value}</span></div>`;

function verdictCard(v) {
  const total = VERDICTS.reduce((a, x) => a + (v[x.key] || 0), 0);
  const seg = total
    ? VERDICTS.filter((x) => v[x.key]).map((x) =>
        html`<span style="flex:${v[x.key]};background:${x.color}"></span>`).join("")
    : html`<span style="flex:1;background:var(--line)"></span>`;
  const top = v.top_layer || {};
  const rows = VERDICTS.map((x) => html`<tr>
      <td><span class="legend"><span class="dot" style="background:${x.color}"></span>${x.label}</span></td>
      <td class="num">${fmt.int(v[x.key])}</td>
      <td class="num muted">${top[x.key] || "—"}</td>
    </tr>`).join("");
  const month = new Date().toLocaleDateString("en-US", { month: "short" }) + " ’" + String(new Date().getFullYear()).slice(2);
  return html`<section class="card" aria-label="Detections by verdict">
    <div class="card-head">
      <div class="card-title">Verdicts<span class="sub">Last 30 days</span></div>
      <span class="month">${month}</span>
    </div>
    <div class="segbar" role="img" aria-label="Verdict breakdown">${raw(seg)}</div>
    <div class="divider"></div>
    <table class="compact tn">
      <thead><tr><th>Verdict</th><th class="num">Files</th><th class="num">Top layer</th></tr></thead>
      <tbody>${raw(rows)}</tbody>
    </table>
  </section>`;
}

function layerStrip(l) {
  const items = [
    { icon: "fingerprint", name: "Hash database", desc: `${compact(l.hash_count)} ${l.hash_count === 1 ? "signature" : "signatures"}` },
    { icon: "rule", name: "YARA rules", desc: `${fmt.int(l.rule_count)} loaded` },
    { icon: "neurology", name: "ML detector", desc: l.ml_status === "ready" ? "EMBER2024 · LightGBM" : l.ml_status },
    { icon: "auto_awesome", name: "AI analyst", desc: l.ai_connected ? "Connected" : "Not configured" },
  ];
  return html`<section class="strip four" aria-label="Detection layers">
    ${raw(items.map((x) => html`<div class="item"><span class="ms" aria-hidden="true">${x.icon}</span>
      <div><span class="name">${x.name}</span><span class="desc">${x.desc}</span></div></div>`).join(""))}
  </section>`;
}

const compact = (n) => new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n || 0);
