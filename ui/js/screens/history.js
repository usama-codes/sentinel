// History: every finished scan, newest first. Each row opens its results.
import { call } from "../api.js";
import { html, raw, fmt, when } from "../util.js";

const KIND = { quick: "Quick scan", full: "Full scan", custom: "Folder scan", files: "File scan", watch: "Downloads watcher" };
const STATUS = { done: "Finished", cancelled: "Cancelled", error: "Failed" };

export async function render(main) {
  const scans = await call("get_history");
  const files = scans.reduce((a, s) => a + (s.files_scanned || 0), 0);
  const threats = scans.reduce((a, s) => a + (s.malicious || 0) + (s.suspicious || 0), 0);

  main.innerHTML = html`
    <section class="header">
      <h1 class="display">${scans.length ? "Scan history" : "No scans yet"}</h1>
      <div class="side">
        <div class="text">
          <h2 class="section-title">${scans.length ? `${fmt.int(scans.length)} ${scans.length === 1 ? "scan" : "scans"}` : "Get started"}</h2>
          <p class="body-text muted">${scans.length
            ? `${fmt.int(files)} files checked, ${fmt.int(threats)} flagged. Open a scan to review or export it`
            : "Run a quick scan and it will show up here"}</p>
        </div>
        <div class="actions"><a class="pill primary" href="#/scan"><span class="ms" aria-hidden="true">radar</span>New scan</a></div>
      </div>
    </section>
    ${raw(scans.length ? html`<section class="card" aria-label="Past scans">
      <div class="card-title">Past scans<span class="sub">Newest first</span></div>
      <div class="divider"></div>
      <div class="table-wrap"><table>
        <thead><tr><th>When</th><th>Type</th><th class="num">Files</th><th class="num">Malicious</th><th class="num">Suspicious</th><th style="padding-left:40px">Status</th><th><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${raw(scans.map((s) => html`<tr>
          <td class="tn"><span class="name">${when(s.started_at)}</span></td>
          <td>${KIND[s.kind] || s.kind}</td>
          <td class="num">${fmt.int(s.files_scanned)}</td>
          <td class="num">${raw(s.malicious ? html`<span class="vdot"><span class="dot" style="background:var(--threat)"></span>${fmt.int(s.malicious)}</span>` : "0")}</td>
          <td class="num">${raw(s.suspicious ? html`<span class="vdot"><span class="dot" style="background:var(--suspicious)"></span>${fmt.int(s.suspicious)}</span>` : "0")}</td>
          <td style="color:var(--slate);padding-left:40px">${STATUS[s.status] || s.status}</td>
          <td class="num"><a class="pill row" href="#/scan/${s.id}">Open<span class="ms" aria-hidden="true">chevron_right</span></a></td>
        </tr>`).join(""))}</tbody></table></div>
    </section>` : "")}`;
}
