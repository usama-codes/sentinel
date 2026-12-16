// Small DOM helpers. Everything from disk (file names, paths) is untrusted: always go through esc()/html``.

export const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

/** Tagged template that escapes every interpolation except values wrapped with raw(). */
export function html(strings, ...values) {
  return strings.reduce((out, s, i) => {
    if (i >= values.length) return out + s;
    const v = values[i];
    const str = Array.isArray(v) ? v.map((x) => (x && x.__raw ? x.s : esc(x))).join("")
      : v && v.__raw ? v.s : esc(v);
    return out + s + str;
  }, "");
}
export const raw = (s) => ({ __raw: true, s });

export const fmt = {
  int: (n) => Number(n || 0).toLocaleString("en-US"),
  pct: (x, d = 1) => `${(Number(x || 0) * 100).toFixed(d)}`,
  size(b) {
    if (!b) return "0 B";
    const u = ["B", "KB", "MB", "GB"]; let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return `${b.toFixed(b < 10 && i ? 1 : 0)} ${u[i]}`;
  },
  ago(iso) {
    if (!iso) return "Never";
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (s < 60) return "Just now";
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    const d = Math.floor(s / 86400);
    return d === 1 ? "Yesterday" : `${d} days ago`;
  },
  day: (iso) => new Date(iso + "T00:00:00").toLocaleDateString("en-US", { weekday: "short" }),
};

/** Bottom toast. `action` = { label, href } adds a link (e.g. "Open results"). */
export function toast(message, icon = "error", action = null) {
  document.querySelector(".toast")?.remove();
  const t = document.createElement("div");
  t.className = `toast ${icon === "error" ? "" : "ok"}`; t.setAttribute("role", "status");
  t.innerHTML = html`<span class="ms" aria-hidden="true">${icon}</span><span>${message}</span>${raw(
    action ? html`<a href="${action.href}">${action.label}</a>` : "")}`;
  t.querySelector("a")?.addEventListener("click", () => t.remove());
  document.body.append(t);
  setTimeout(() => t.remove(), action ? 9000 : 5000);
}

/** Modal confirmation (spec §10.1.6: confirm before restore or empty). Resolves true/false. */
export function confirmDialog({ title, body, confirm = "Confirm", icon = "" }) {
  return new Promise((resolve) => {
    const d = document.createElement("dialog");
    d.className = "modal";
    d.setAttribute("aria-labelledby", "modal-title");
    d.innerHTML = html`
      <h2 class="section-title" id="modal-title">${title}</h2>
      <p class="body-text muted">${body}</p>
      <div class="modal-actions">
        <button class="pill secondary" type="button" value="no">Cancel</button>
        <button class="pill primary" type="button" value="yes">${raw(icon ? html`<span class="ms" aria-hidden="true">${icon}</span>` : "")}${confirm}</button>
      </div>`;
    const done = (v) => { d.close(); d.remove(); resolve(v); };
    d.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => done(b.value === "yes")));
    d.addEventListener("cancel", (e) => { e.preventDefault(); done(false); });
    document.body.append(d);
    d.showModal();
    d.querySelector('[value="no"]').focus();
  });
}

export const when = (iso) => {
  if (!iso) return "—";
  const d = new Date(iso), now = new Date();
  const time = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  if (d.toDateString() === now.toDateString()) return `Today ${time}`;
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return `Yesterday ${time}`;
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", ...(d.getFullYear() !== now.getFullYear() && { year: "numeric" }) });
};
