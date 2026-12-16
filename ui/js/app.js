// Router + window chrome + drag-and-drop. Screens live in js/screens/*.js and export render(main, params).
import { call, on, isMock } from "./api.js";
import { toast } from "./util.js";
import * as dashboard from "./screens/dashboard.js";
import * as scan from "./screens/scan.js";
import * as threat from "./screens/threat.js";
import * as quarantine from "./screens/quarantine.js";
import * as history from "./screens/history.js";
import * as settings from "./screens/settings.js";

const routes = {
  dashboard: { screen: dashboard, title: "Dashboard", nav: "dashboard" },
  scan: { screen: scan, title: "Scan results", nav: "scan" },
  threat: { screen: threat, title: "Threat detail", nav: "scan" },
  quarantine: { screen: quarantine, title: "Quarantine", nav: "quarantine" },
  history: { screen: history, title: "History", nav: "history" },
  settings: { screen: settings, title: "Settings", nav: "settings" },
};

const main = document.getElementById("main");
let cleanup = null;

async function route() {
  const [name = "dashboard", ...params] = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const r = routes[name] || routes.dashboard;
  document.getElementById("where").textContent = r.title;
  document.querySelectorAll(".rail a").forEach((a) =>
    a.dataset.route === r.nav ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  if (typeof cleanup === "function") cleanup();
  cleanup = null;
  document.getElementById("scroll").scrollTop = 0;
  try {
    cleanup = await r.screen.render(main, params, r);
  } catch (e) {
    console.error(e);
    toast(`Something went wrong: ${e.message || e}`);
  }
}
window.addEventListener("hashchange", route);
route();

// ---------- title bar ----------
document.getElementById("win-min").addEventListener("click", () => call("win_minimize"));
const maxBtn = document.getElementById("win-max");
async function toggleMax() {
  const maximized = await call("win_toggle_maximize");
  maxBtn.setAttribute("aria-label", maximized ? "Restore" : "Maximize");
}
maxBtn.addEventListener("click", toggleMax);
document.getElementById("drag").addEventListener("dblclick", toggleMax);
document.getElementById("win-close").addEventListener("click", () => call("win_close"));

// ---------- global scan events ----------
on("onScanStarted", ({ scan_id }) => { location.hash = `#/scan/${scan_id}`; });
on("onScanError", ({ message }) => toast(`Scan failed: ${message}`));

// Downloads watcher: scans run in the background; only speak up if something was found.
const watched = new Set();
on("onWatcherScan", ({ scan_id }) => watched.add(scan_id));
on("onScanDone", (p) => {
  if (!watched.delete(p.scan_id)) return;
  const found = (p.malicious || 0) + (p.suspicious || 0);
  if (found) toast(`New download flagged: ${found} ${found === 1 ? "file needs" : "files need"} a look`, "error",
    { label: "Review", href: `#/scan/${p.scan_id}` });
});

// ---------- whole-window drag-and-drop (paths come from the Python DOM handler) ----------
const drop = document.getElementById("drop");
let depth = 0;
window.addEventListener("dragenter", (e) => { e.preventDefault(); depth++; drop.classList.add("on"); });
window.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; drop.classList.remove("on"); } });
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", async (e) => {
  e.preventDefault(); depth = 0; drop.classList.remove("on");
  if (isMock()) {
    const id = await call("scan_files", [...e.dataTransfer.files].map((f) => f.name));
    location.hash = `#/scan/${id}`;
  }
});
