// Quarantine (spec §10.6.4): encrypted vault with restore (confirmed), delete and "Empty all" (confirmed).
import { call } from "../api.js";
import { html, raw, fmt, toast, confirmDialog, when } from "../util.js";

export async function render(main) {
  const q = await call("list_quarantine");
  const n = q.items.length;

  main.innerHTML = html`
    <section class="header">
      <h1 class="display">Quarantine</h1>
      <div class="side">
        <div class="text" style="padding-top:6px">
          <h2 class="section-title">Locked files</h2>
          <p class="body-text muted">Files here are encrypted and can’t run. Restore one only if you trust where it came from</p>
        </div>
        <div class="actions" style="padding-top:0">
          <button class="pill secondary" type="button" id="empty" style="height:52px;font-size:16px" ${raw(n ? "" : "disabled")}>
            <span class="ms" aria-hidden="true">delete</span>Empty all</button>
        </div>
      </div>
    </section>

    <section class="card" aria-label="Quarantined files">
      <div class="card-head">
        <div class="card-title">${n ? `${n} ${n === 1 ? "file" : "files"}` : "Nothing in quarantine"}<span class="sub">${n ? `${fmt.size(q.total_size)} total` : "Threats you lock away will show up here"}</span></div>
        <span class="chip">auto-delete after ${q.auto_delete_days} days</span>
      </div>
      <div class="divider"></div>
      ${raw(n ? table(q.items) : html`<div class="empty"><span class="ms" aria-hidden="true">shield</span>
        <p class="body-text muted">Your vault is empty. When a scan finds something, choose Quarantine to lock it here.</p>
        <a class="pill secondary" href="#/scan"><span class="ms" aria-hidden="true">radar</span>Scan something</a></div>`)}
    </section>

    <section class="strip three" aria-label="How quarantine works">
      ${raw(how("lock", "Encrypted", "Stored so it can’t be opened by accident"))}
      ${raw(how("block", "Can’t run", "The original is removed; only an encrypted copy remains"))}
      ${raw(how("undo", "Restorable", "Puts it back where it was"))}
    </section>`;

  const byId = Object.fromEntries(q.items.map((it) => [it.id, it]));
  main.querySelectorAll("[data-restore]").forEach((b) => b.addEventListener("click", async () => {
    const it = byId[b.dataset.restore];
    const ok = await confirmDialog({
      title: `Restore ${it.name}?`,
      body: `It goes back to ${it.folder}, unlocked and able to run. Sentinel flagged it as ${it.threat || "a threat"}.`,
      confirm: "Restore", icon: "undo",
    });
    if (!ok) return;
    const res = await call("restore", it.id);
    if (res.error) toast(`Couldn't restore ${it.name}: ${res.error}`);
    else toast(`Restored to ${res.path}`, "undo");
    render(main);
  }));
  main.querySelectorAll("[data-delete]").forEach((b) => b.addEventListener("click", async () => {
    const it = byId[b.dataset.delete];
    const ok = await confirmDialog({
      title: `Delete ${it.name} for good?`,
      body: "The encrypted copy is erased. This can’t be undone.", confirm: "Delete", icon: "delete",
    });
    if (!ok) return;
    await call("delete", it.id);
    toast(`${it.name} deleted`, "delete");
    render(main);
  }));
  main.querySelector("#empty").addEventListener("click", async () => {
    const ok = await confirmDialog({
      title: `Empty quarantine?`,
      body: `All ${n} locked ${n === 1 ? "file is" : "files are"} erased for good. This can’t be undone.`,
      confirm: "Empty all", icon: "delete",
    });
    if (!ok) return;
    const removed = await call("empty_quarantine");
    toast(`${removed} ${removed === 1 ? "file" : "files"} deleted`, "delete");
    render(main);
  });
}

const how = (icon, name, desc) => html`<div class="item"><span class="ms" aria-hidden="true" style="color:var(--slate)">${icon}</span>
  <div><span class="name">${name}</span><span class="desc">${desc}</span></div></div>`;

function table(items) {
  return html`<div class="table-wrap"><table>
    <thead><tr><th>File</th><th>Threat</th><th>Original location</th><th>Locked</th><th><span class="sr-only">Actions</span></th></tr></thead>
    <tbody>${raw(items.map((it) => html`<tr>
      <td><span class="name">${it.name}</span></td>
      <td><span class="vdot"><span class="dot" style="background:var(--threat)"></span>${it.threat || "Threat"}</span></td>
      <td style="color:var(--slate)" title="${it.original_path}">${it.folder}</td>
      <td class="tn" style="color:var(--slate)">${when(it.locked_at)}</td>
      <td class="actions"><button class="pill row" type="button" style="padding:0 16px" data-restore="${it.id}">Restore</button>
        <button class="icon-btn" type="button" data-delete="${it.id}" aria-label="Delete ${it.name}"><span class="ms" aria-hidden="true">delete</span></button></td>
    </tr>`).join(""))}</tbody></table></div>`;
}
