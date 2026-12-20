// Settings: engine and analyst status, the Downloads watcher, and where data lives. Config is in config.toml / .env.
import { call } from "../api.js";
import { html, raw, fmt, toast } from "../util.js";

const PROVIDER = { anthropic: "Anthropic", openai: "OpenAI", gemini: "Google Gemini" };
const KEY_VAR = { anthropic: "ANTHROPIC_API_KEY", openai: "OPENAI_API_KEY", gemini: "GEMINI_API_KEY" };

export async function render(main) {
  const s = await call("get_settings");
  const e = s.engine, a = s.analyst, w = s.watcher;
  const th = e.thresholds || {};

  main.innerHTML = html`
    <section class="header">
      <h1 class="display">Settings</h1>
      <div class="side">
        <div class="text">
          <h2 class="section-title">How Sentinel runs</h2>
          <p class="body-text muted">Detection settings live in config.toml and API keys in .env next to the app. Restart after editing them</p>
        </div>
      </div>
    </section>

    <section class="card" aria-label="Downloads watcher">
      <div class="card-head" style="align-items:center">
        <div class="card-title">Watch downloads<span class="sub">${w.running
          ? `Watching ${w.folders.length} ${w.folders.length === 1 ? "folder" : "folders"} · ${fmt.int(w.files_seen || 0)} new files checked`
          : "Scan new files in Downloads and Desktop as soon as they finish arriving"}</span></div>
        <button class="switch" type="button" role="switch" id="watch" aria-checked="${!!w.running}" aria-label="Watch downloads"></button>
      </div>
      ${raw(w.running && w.folders.length ? html`<div class="divider"></div><p class="small muted">${w.folders.join(" · ")}</p>` : "")}
    </section>

    <div class="grid two">
      <section class="card" aria-label="Detection engine">
        <div class="card-title">Detection engine<span class="sub">Three layers, then the analyst</span></div>
        <div class="divider"></div>
        <dl class="kv">
          <dt>Hash database</dt><dd>${fmt.int(e.hash_count)} known-bad ${e.hash_count === 1 ? "hash" : "hashes"}</dd>
          <dt>YARA rules</dt><dd>${fmt.int(e.rule_count)} rules</dd>
          <dt>ML model</dt><dd>${e.model || "—"}</dd>
          <dt>Model status</dt><dd>${e.ml_status === "ready" ? "Ready" : e.ml_status}</dd>
          <dt>Family model</dt><dd>${e.family_model ? "Loaded" : "Not installed"}</dd>
          <dt>Malicious at</dt><dd>ML score ≥ ${(th.t_high ?? 0).toFixed(3)}</dd>
          <dt>Suspicious at</dt><dd>ML score ≥ ${(th.t_low ?? 0).toFixed(3)}</dd>
          <dt>Thresholds</dt><dd>${th.calibrated ? "Calibrated on EMBER2024" : "Defaults (run scripts/calibrate.py)"}</dd>
        </dl>
      </section>

      <section class="card" aria-label="AI analyst">
        <div class="card-head"><div class="card-title">AI analyst<span class="sub">${a.connected ? "Connected" : "Off"}</span></div>
          <span class="ms" aria-hidden="true">auto_awesome</span></div>
        <div class="divider"></div>
        <dl class="kv">
          <dt>Provider</dt><dd>${PROVIDER[a.provider] || a.provider || "—"}</dd>
          <dt>Model</dt><dd>${a.model || "—"}</dd>
          <dt>Sends</dt><dd>${a.send_file_text ? "Findings, file name and text from flagged files" : "Findings, file name and short strings from programs. No script or document text"}</dd>
        </dl>
        <p class="small muted">${raw(a.connected
          ? "The analyst explains flagged files in plain English. It never changes a verdict."
          : html`To turn it on, put <code class="inline">${KEY_VAR[a.provider] || "ANTHROPIC_API_KEY"}=…</code> in the .env file and restart. Scanning works fully without it.`)}</p>
      </section>
    </div>

    <section class="card" aria-label="Storage">
      <div class="card-title">Storage<span class="sub">Where Sentinel keeps its data</span></div>
      <div class="divider"></div>
      <dl class="kv">
        <dt>Data and models</dt><dd>${s.paths.data}</dd>
        <dt>Rules</dt><dd>${s.paths.rules}</dd>
        <dt>Quarantine vault</dt><dd>${s.paths.vault}</dd>
        <dt>Auto-delete quarantine</dt><dd>After ${s.quarantine_days} days</dd>
      </dl>
    </section>`;

  main.querySelector("#watch").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    const want = btn.getAttribute("aria-checked") !== "true";
    btn.disabled = true;
    try {
      await call("set_watcher", want);
      toast(want ? "Watching your downloads" : "Stopped watching downloads", want ? "check_circle" : "remove");
    } catch (err) {
      toast(`Couldn't change the watcher: ${err.message || err}`);
    }
    render(main);
  });
}
