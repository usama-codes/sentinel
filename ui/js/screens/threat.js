// Threat detail (spec §10.6.3): why it was flagged (SHAP), risk, family, AI analyst, pipeline strip.
import { call, on } from "../api.js";
import { html, raw, fmt, toast, confirmDialog } from "../util.js";

export async function render(main, [id]) {
  const resultId = Number(id);
  const d = await call("get_result", resultId);
  if (!d || d.error) {
    main.innerHTML = html`<section class="header"><h1 class="display">File not found</h1></section>
      <a class="pill secondary" href="#/scan"><span class="ms" aria-hidden="true">arrow_back</span>Back to scans</a>`;
    return;
  }
  paint(main, d);

  const off = on("onAnalystReady", ({ result_id, analyst }) => {
    if (result_id !== resultId) return;
    d.analyst = analyst;
    d.analyst_state = !analyst ? "off" : analyst.error ? "error" : "ready";
    const card = main.querySelector("#analyst");
    if (card) card.outerHTML = analystCard(d);
    main.querySelector("#pipeline").outerHTML = pipeline(d);
  });
  return off;
}

function paint(main, d) {
  const r = d.result;
  const name = r.path.split(/[\\/]/).pop();
  const folder = r.path.split(/[\\/]/).slice(-2, -1)[0] || "";
  const sig = r.signed === true ? "digitally signed" : r.signed === false ? "no digital signature" : "";
  const facts = [folder, fmt.size(r.size), r.file_type, sig].filter(Boolean).join(" · ");
  const showAnalyst = d.analyst_state !== "off";
  const yaraHits = r.layers.find((l) => l.layer === "yara")?.meta?.rules?.length || 0;

  main.innerHTML = html`
    <section class="header">
      <div class="lead">
        <a class="back" href="#/scan/${d.scan_id}"><span class="ms" aria-hidden="true">arrow_back</span>Scan results</a>
        <h1 class="display">${d.allowed && r.verdict !== "malicious" ? "You marked this file as safe" : `This file is ${r.verdict}`}</h1>
      </div>
      <div class="side">
        <div class="text deep">
          <h2 class="section-title" title="${r.path}">${name}</h2>
          <p class="body-text muted">${facts}</p>
        </div>
        <div class="actions deep">${raw(actions(d))}</div>
      </div>
    </section>

    <div class="grid two">
      <section class="card hero ${showAnalyst ? "span-rows-2" : ""}" aria-label="Why it was flagged">
        <div class="panel" style="padding-bottom:var(--s-7)">
          <div class="card-title lg">Why it was flagged<span class="sub">${r.signals?.length ? "Top model signals" : "Layer findings"}</span></div>
          ${raw(why(r))}
        </div>
        <div class="stats">
          ${raw(stat("ML score", r.ml_score == null ? "—" : r.ml_score.toFixed(2)))}
          ${raw(stat("Threshold", d.thresholds.t_high.toFixed(2)))}
          ${raw(stat("YARA hits", fmt.int(yaraHits)))}
        </div>
      </section>

      <div class="grid two">
        ${raw(riskCard(r, d.thresholds))}
        ${raw(familyCard(r))}
      </div>

      ${raw(showAnalyst ? analystCard(d) : "")}
    </div>

    ${raw(pipeline(d))}`;

  main.querySelector("#quarantine")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    const res = await call("quarantine", [d.id]);
    if (res.failed?.length) {
      toast(`Couldn't quarantine ${res.failed[0].name}: ${res.failed[0].error}`);
      btn.disabled = false;
      return;
    }
    toast(`${name} is locked in quarantine`, "shield_lock", { label: "View", href: "#/quarantine" });
    paint(main, await call("get_result", d.id));
  });
  main.querySelector("#safe")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({
      title: `Trust ${name}?`,
      body: "Future scans will report this exact file as clean, unless it shows up in the known-malware hash database. Only do this if you know where it came from.",
      confirm: "Mark as safe",
    });
    if (!ok) return;
    btn.disabled = true;
    await call("mark_safe", d.id);
    toast("Marked as safe. Future scans will skip it", "check_circle");
    paint(main, await call("get_result", d.id));
  });
}

function actions(d) {
  const quarantine = d.quarantined
    ? html`<a class="pill primary" href="#/quarantine"><span class="ms" aria-hidden="true">lock</span>In quarantine</a>`
    : d.exists
      ? html`<button class="pill primary" type="button" id="quarantine"><span class="ms" aria-hidden="true">shield_lock</span>Quarantine</button>`
      : html`<button class="pill primary" type="button" disabled title="The file was moved or deleted after the scan"><span class="ms" aria-hidden="true">shield_lock</span>File is gone</button>`;
  const safe = d.allowed
    ? html`<button class="pill secondary" type="button" disabled>Marked as safe</button>`
    : html`<button class="pill secondary" type="button" id="safe" ${raw(d.quarantined ? "disabled" : "")}>Mark as safe</button>`;
  return quarantine + safe;
}

const stat = (label, value) => html`<div class="stat"><span class="label">${label}</span><span class="value">${value}</span></div>`;

function why(r) {
  const signals = r.signals || [];
  if (signals.length) {
    const max = Math.max(...signals.map((s) => Math.abs(s.contribution)), 1e-9);
    return html`<div class="shap">${raw(signals.map((s, i) => {
      const v = s.contribution;
      const txt = `${v >= 0 ? "+" : "−"}${Math.abs(v).toFixed(2)}`;
      const w = Math.max(6, Math.round((Math.abs(v) / max) * 100));
      return html`<div class="row">
        <div class="top"><span>${s.label}</span><span class="val ${i === 0 && v > 0 ? "chip" : ""}">${txt}</span></div>
        <div class="bar ${v < 0 ? "neg" : ""}" style="width:${w}%" role="img" aria-label="${v >= 0 ? "Raises" : "Lowers"} the score by ${Math.abs(v).toFixed(2)}"></div>
      </div>`;
    }).join(""))}</div>`;
  }
  // Not scored by the model (non-PE, too big) or no signals: show what the other layers found.
  const yara = r.layers.find((l) => l.layer === "yara");
  const hash = r.layers.find((l) => l.layer === "hash");
  const ml = r.layers.find((l) => l.layer === "ml");
  const items = [];
  if (hash?.hit) items.push(html`<li><span>Known malware hash</span><span class="muted">${hash.detail || "SHA-256 is in the hash database"}</span></li>`);
  for (const rule of yara?.meta?.rules || []) {
    items.push(html`<li><span>${rule.description || rule.rule}</span><span class="muted">YARA rule ${rule.rule} · ${rule.severity} severity</span></li>`);
  }
  return html`<div class="shap">
    ${raw(items.length ? html`<ul class="rules">${raw(items.join(""))}</ul>` : "")}
    <p class="note">${ml?.skipped ? `The ML model didn't score this file (${ml.detail.replace(/^./, (c) => c.toLowerCase())}), so there are no model signals. ` : ""}${r.reason || ""}</p>
  </div>`;
}

function riskCard(r, t) {
  if (r.ml_score != null) {
    const level = r.ml_score >= t.t_high ? "high" : r.ml_score >= t.t_low ? "medium" : "low";
    return html`<section class="card dark compact" aria-label="Risk">
      <div class="card-title">Risk<span class="sub">Model confidence</span></div>
      <div class="figure"><span class="big">${Math.round(r.ml_score * 100)}%</span><span class="chip ${level === "high" ? "pink" : ""}">${level}</span></div>
    </section>`;
  }
  const high = r.verdict === "malicious";
  return html`<section class="card dark compact" aria-label="Risk">
    <div class="card-title">Risk<span class="sub">From rules</span></div>
    <div class="figure"><span class="big">${high ? "High" : "Medium"}</span><span class="chip ${high ? "pink" : ""}">${high ? "known threat" : "check"}</span></div>
  </section>`;
}

function familyCard(r) {
  const src = r.facts?.family_source;
  const chip = src === "Best guess" && r.facts.family_prob != null ? `${Math.round(r.facts.family_prob * 100)}% match`
    : src === "Known hash" ? "exact match" : src === "YARA rule" ? "rule match" : "";
  return html`<section class="card compact" aria-label="Family">
    <div class="card-title">Family<span class="sub">${src || "Not identified"}</span></div>
    <div class="figure"><span class="fam">${r.family && r.family !== "Unknown family" ? r.family : "Unknown"}</span>${raw(chip ? html`<span class="chip">${chip}</span>` : "")}</div>
  </section>`;
}

const REC = { quarantine: "Recommends quarantine", review: "Recommends a closer look", likely_benign: "Thinks it may be benign" };

function analystCard(d) {
  const a = d.analyst;
  let bodyHtml;
  if (d.analyst_state === "loading") {
    bodyHtml = html`<div class="skels" aria-label="Writing summary…" role="status">
      <div class="skel" style="width:96%"></div><div class="skel" style="width:88%"></div>
      <div class="skel" style="width:92%"></div><div class="skel" style="width:54%"></div></div>`;
  } else if (d.analyst_state === "error" || !a) {
    bodyHtml = html`<p class="body-text muted">The AI summary is unavailable right now (no connection, or the reply didn't pass validation). The verdict above doesn't depend on it.</p>`;
  } else {
    bodyHtml = html`<p class="summary">${a.summary}</p>
      ${raw(a.behaviour?.length ? html`<ul>${raw(a.behaviour.map((b) => html`<li>${b}</li>`).join(""))}</ul>` : "")}
      <div class="foot"><span class="chip">${REC[a.recommendation] || a.recommendation}</span>
        <span class="small muted">${a.confidence} confidence · ${a.model || a.provider || ""}</span></div>`;
  }
  return html`<section class="card analyst" id="analyst" aria-label="AI analyst" aria-busy="${d.analyst_state === "loading"}">
    <div class="card-head"><div class="card-title">AI analyst<span class="sub">Plain-English summary</span></div>
      <span class="ms" aria-hidden="true">auto_awesome</span></div>
    <div class="divider"></div>
    ${raw(bodyHtml)}
    <span class="small muted">AI-generated from the signals above. Check before acting. It can't change the verdict.</span>
  </section>`;
}

function pipeline(d) {
  const r = d.result, t = d.thresholds;
  const L = Object.fromEntries(r.layers.map((l) => [l.layer, l]));
  const item = (icon, hit, name, desc) => html`<div class="item">
    <span class="ms ${hit ? "hit" : "none"}" aria-hidden="true">${icon}</span>
    <div><span class="name">${name}</span><span class="desc">${desc}</span></div></div>`;

  const hash = L.hash || {};
  const yara = L.yara || {};
  const ml = L.ml || {};
  const rules = yara.meta?.rules || [];
  const mlHit = !ml.skipped && ml.score != null && ml.score >= t.t_low;
  const mlDesc = ml.skipped ? ml.detail : `${ml.score >= t.t_high ? "Malicious" : ml.score >= t.t_low ? "Suspicious" : "Clean"}, ${ml.score.toFixed(2)}`;

  let aIcon = "remove", aHit = false, aDesc = "Off, no API key";
  if (d.analyst_state === "loading") aDesc = "Writing summary…";
  else if (d.analyst_state === "error") aDesc = "Unavailable";
  else if (d.analyst_state === "ready" && d.analyst) {
    const agrees = d.analyst.recommendation === "quarantine" || (r.verdict === "suspicious" && d.analyst.recommendation === "review");
    aIcon = agrees ? "check_circle" : "error"; aHit = true;
    aDesc = agrees ? "Agrees, summary ready" : "Disagrees, check the summary";
  }
  return html`<section class="strip four" id="pipeline" aria-label="Detection pipeline">
    ${raw(item(hash.hit ? "error" : "remove", hash.hit, "Hash database", hash.hit ? `Known: ${hash.detail}` : hash.detail || "No match, new file"))}
    ${raw(item(rules.length ? "error" : "remove", rules.length, "YARA rules", rules.length ? `Matched ${rules.map((x) => x.rule).join(", ")}` : "No rule matched"))}
    ${raw(item(mlHit ? "error" : "remove", mlHit, "ML detector", mlDesc))}
    ${raw(item(aIcon, aHit, "AI analyst", aDesc))}
  </section>`;
}
