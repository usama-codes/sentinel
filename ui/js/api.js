// Bridge to Python (window.pywebview.api). Opened in a plain browser, it falls back to mock data
// so the UI can be developed without the engine.

// A native webview host exists before pywebview has injected its bridge, so inside the app we always
// wait for the bridge, however long it takes. Only a plain browser may fall back to mock data.
const embedded = !!(window.chrome?.webview || window.webkit?.messageHandlers || window.qt);

const ready = new Promise((resolve) => {
  // pywebview creates `api` empty and fills it just before firing pywebviewready
  if (window.pywebview?.api?.get_dashboard) return resolve(window.pywebview.api);
  window.addEventListener("pywebviewready", () => resolve(window.pywebview.api), { once: true });
  if (!embedded) setTimeout(() => { if (!window.pywebview) resolve(mockApi()); }, 400);
});

export const isMock = () => !embedded && !window.pywebview;

export async function call(method, ...args) {
  const api = await ready;
  return api[method](...args);
}

// ---------- events pushed from Python via evaluate_js ----------
const listeners = { onScanStarted: new Set(), onScanProgress: new Set(), onScanDone: new Set(), onScanError: new Set(), onAnalystReady: new Set(), onWatcherScan: new Set() };
for (const name of Object.keys(listeners)) {
  window[name] = (payload) => listeners[name].forEach((fn) => fn(payload));
}
export function on(name, fn) { listeners[name].add(fn); return () => listeners[name].delete(fn); }

// ---------- mock ----------
function mockApi() {
  const today = new Date();
  const week = [...Array(7)].map((_, i) => {
    const d = new Date(today); d.setDate(d.getDate() - (6 - i));
    return { date: d.toISOString().slice(0, 10), count: [312, 540, 268, 1204, 455, 389, 610][i] };
  });
  const scans = {};
  let nextId = 100;
  const vault = [{ id: "q0", name: "keygen_v2.exe", original_path: "D:\\Tools\\keygen_v2.exe", folder: "D:\\Tools", size: 912384,
    threat: "Adware", locked_at: new Date(Date.now() - 14 * 86400e3).toISOString() }];
  const analysed = new Set(), allowed = new Set();
  const watcher = { running: false, folders: [], files_seen: 0 };
  return {
    async get_dashboard() {
      return {
        protected: true,
        last_scan: { kind: "quick", finished_at: new Date(Date.now() - 2 * 3600e3).toISOString(), files_scanned: 610, malicious: 0, suspicious: 0 },
        week,
        verdicts: { clean: 3741, suspicious: 21, malicious: 4, skipped: 12, quarantined: 3, top_layer: { clean: "ML", suspicious: "ML", malicious: "ML + YARA" } },
        detection: { tpr_at_1fpr: 0.9448, false_alarm_rate: 0.01, calibrated: false },
        layers: { hash_count: 1042381, rule_count: 148, model: "EMBER2024_PE", ml_status: "ready", ai_connected: true },
      };
    },
    async start_scan(kind) { return fakeScan(kind); },
    async scan_files(paths) { return fakeScan("files", paths); },
    async cancel_scan(id) { scans[id] && (scans[id].cancel = true); return true; },
    async get_scan(id, filter) {
      if (!scans[id]) demoScan(id); // deep link in the browser: show a finished demo scan
      const s = scans[id];
      const rows = s.rows.filter((r) => filter === "all" || (filter === "clean" ? r.verdict === "clean" : r.verdict !== "clean"));
      return { scan: s.summary, rows };
    },
    async get_result(id) {
      const row = Object.values(scans).flatMap((x) => x.rows).find((r) => r.id === Number(id)) || fakeRowsList()[0];
      const scanId = Number(Object.keys(scans).find((k) => scans[k].rows.includes(row)) || 100);
      const result = fakeResult(row);
      const flagged = row.verdict !== "clean";
      if (flagged && !analysed.has(row.id)) setTimeout(() => {
        analysed.add(row.id);
        window.onAnalystReady({ result_id: row.id, analyst: fakeAnalyst(row) });
      }, 1600);
      return { id: row.id, scan_id: scanId, result, thresholds: { t_high: 0.82, t_low: 0.5 },
        analyst: analysed.has(row.id) ? fakeAnalyst(row) : null, analyst_state: !flagged ? "off" : analysed.has(row.id) ? "ready" : "loading",
        quarantined: vault.find((v) => v.name === row.name)?.id || null, exists: true, allowed: allowed.has(row.id) };
    },
    async mark_safe(id) { allowed.add(Number(id)); return true; },
    async quarantine(ids) {
      const rows = Object.values(scans).flatMap((x) => x.rows);
      for (const id of ids) {
        const r = rows.find((x) => x.id === Number(id)); if (!r || vault.some((v) => v.name === r.name)) continue;
        r.quarantined = true;
        vault.unshift({ id: `q${id}`, name: r.name, original_path: r.path, folder: r.path.replace(/\\[^\\]*$/, ""), size: r.size,
          threat: r.family || r.verdict, locked_at: new Date().toISOString() });
      }
      return { done: ids, failed: [] };
    },
    async list_quarantine() { return { items: vault, total_size: vault.reduce((a, v) => a + v.size, 0), auto_delete_days: 30 }; },
    async restore(qid) { const i = vault.findIndex((v) => v.id === qid); const [v] = vault.splice(i, 1); return { path: v.original_path }; },
    async delete(qid) { vault.splice(vault.findIndex((v) => v.id === qid), 1); return true; },
    async empty_quarantine() { const n = vault.length; vault.length = 0; return n; },
    async get_history() {
      return [
        { id: 100, kind: "quick", started_at: new Date(Date.now() - 2 * 3600e3).toISOString(), files_scanned: 1284, malicious: 2, suspicious: 1, status: "done" },
        { id: 99, kind: "files", started_at: new Date(Date.now() - 26 * 3600e3).toISOString(), files_scanned: 3, malicious: 0, suspicious: 0, status: "done" },
        { id: 98, kind: "full", started_at: new Date(Date.now() - 6 * 86400e3).toISOString(), files_scanned: 182340, malicious: 0, suspicious: 4, status: "cancelled" },
      ];
    },
    async export_report(id) { return { html: `C:\\Users\\demo\\Documents\\sentinel-scan-${id}.html` }; },
    async get_settings() {
      return { engine: { hash_count: 1042381, rule_count: 148, model: "EMBER2024_PE", ml_status: "ready", family_model: true,
          thresholds: { t_high: 0.82, t_low: 0.5, calibrated: true } },
        analyst: { provider: "anthropic", model: "claude-sonnet-5-5", connected: true },
        paths: { data: "C:\\Sentinel\\data", rules: "C:\\Sentinel\\rules", vault: "C:\\Users\\demo\\AppData\\Local\\Sentinel\\vault" },
        quarantine_days: 30, watcher };
    },
    async set_watcher(on) { watcher.running = on; watcher.folders = on ? ["C:\\Users\\demo\\Downloads", "C:\\Users\\demo\\Desktop"] : []; return watcher; },
    async pick_files() { return ["C:\\Users\\demo\\Downloads\\setup.exe"]; },
    async pick_folder() { return "C:\\Users\\demo\\Downloads"; },
    async win_minimize() {}, async win_toggle_maximize() { return false; }, async win_close() {},
  };

  function demoScan(id) {
    fakeRows(id, "quick");
    Object.assign(scans[id].summary, { status: "done", files_scanned: 1284, clean: 1281, finished_at: new Date(Date.now() + 38e3).toISOString() });
  }

  function fakeRows(id, kind) {
    const rows = fakeRowsList();
    scans[id] = { rows, summary: { id, kind, status: "running", started_at: new Date().toISOString(), files_scanned: 0, malicious: 2, suspicious: 1, clean: 0, skipped: 0 } };
  }

  function fakeResult(r) {
    const pe = r.ml_score != null;
    const layers = [
      { layer: "hash", hit: r.name === "eicar.com", skipped: false, score: null, detail: r.name === "eicar.com" ? "EICAR-Test-File" : "No match, new file", meta: {} },
      { layer: "yara", hit: r.caught_by.includes("YARA"), skipped: false, score: null, detail: "",
        meta: { rules: r.caught_by.includes("YARA") ? [r.name === "eicar.com"
          ? { rule: "EICAR_Test_File", severity: "high", description: "EICAR antivirus test file" }
          : { rule: "Packer_UPX", severity: "medium", description: "Packed with UPX" }] : [] } },
      { layer: "ml", hit: pe && r.ml_score >= 0.5, skipped: !pe, score: r.ml_score, detail: pe ? "" : "Not a PE file", meta: {} },
    ];
    return { path: r.path, sha256: "ab".repeat(32), size: r.size, file_type: r.file_type, signed: pe ? false : null,
      verdict: r.verdict, caught_by: r.caught_by.split(" + ").filter(Boolean), layers, ml_score: r.ml_score, family: r.family,
      reason: pe ? "" : "Matched a high-severity YARA rule and the known-malware hash list",
      facts: { family_source: r.family ? (pe ? "Best guess" : "Known hash") : null, family_prob: 0.64 },
      signals: pe ? [
        { label: "Writes into other processes", contribution: 0.21 },
        { label: "Packed code section (entropy 7.6)", contribution: 0.18 },
        { label: "No digital signature", contribution: 0.09 },
        { label: "Unusual imports", contribution: 0.06 },
        { label: "Has debug info (points to safe)", contribution: -0.04 }] : [] };
  }

  function fakeAnalyst(r) {
    return { summary: r.ml_score != null
      ? "This looks like a downloader. It hides most of its code, then allocates memory in another running program and writes into it, a common way to sneak in a second payload. The file isn’t signed. Quarantine it and don’t open attachments from the same sender."
      : "This is the EICAR test file, a harmless string antivirus products use to check they are working. It can’t do anything, but quarantining it shows the pipeline works.",
      behaviour: ["Code section is packed (high entropy)", "Imports for writing into other processes"],
      recommendation: "quarantine", confidence: "medium", provider: "anthropic", model: "claude-sonnet-5-5" };
  }

  function fakeRowsList() {
    return [
      { id: 1, name: "invoice_viewer.exe", path: "C:\\Users\\demo\\Downloads\\invoice_viewer.exe", verdict: "malicious", caught_by: "ML + YARA", ml_score: 0.97, family: "AgentTesla", size: 1843200, file_type: "Windows executable, 32-bit" },
      { id: 2, name: "eicar.com", path: "C:\\SentinelTest\\eicar.com", verdict: "malicious", caught_by: "YARA + Hash", ml_score: null, ml_note: "Not a PE file", family: "EICAR-Test-File", size: 68, file_type: "Text file" },
      { id: 3, name: "notepad_upx.exe", path: "C:\\SentinelTest\\notepad_upx.exe", verdict: "suspicious", caught_by: "ML + YARA", ml_score: 0.71, family: null, size: 152064, file_type: "Windows executable, 64-bit" },
      { id: 4, name: "report.pdf", path: "C:\\Users\\demo\\Documents\\report.pdf", verdict: "clean", caught_by: "", ml_score: null, ml_note: "Not a PE file", family: null, size: 402311, file_type: "PDF document" },
    ];
  }

  function fakeScan(kind) {
    const id = nextId++; const total = 240; let n = 0;
    fakeRows(id, kind);
    const tick = setInterval(() => {
      if (scans[id].cancel) n = total;
      n = Math.min(total, n + 17);
      window.onScanProgress({ scan_id: id, scanned: n, total, current: `C:\\Users\\demo\\Downloads\\folder\\file_${n}.dll`, found: n > 120 ? 3 : n > 60 ? 1 : 0 });
      if (n >= total) {
        clearInterval(tick);
        Object.assign(scans[id].summary, { status: scans[id].cancel ? "cancelled" : "done", files_scanned: n, clean: n - 3, finished_at: new Date().toISOString() });
        window.onScanDone({ scan_id: id, status: scans[id].summary.status, scanned: n, total, found: 3, malicious: 2, suspicious: 1, clean: n - 3, skipped: 0 });
      }
    }, 120);
    return id;
  }
}
