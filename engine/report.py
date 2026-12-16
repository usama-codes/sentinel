"""Scan report export: a self-contained HTML page plus the raw JSON next to it."""
from __future__ import annotations

import html
import json
from pathlib import Path

STYLE = """
body{font-family:'Google Sans Flex',system-ui,sans-serif;color:#121417;background:#fff;margin:0;padding:48px;max-width:1100px}
h1{font-size:44px;font-weight:480;letter-spacing:-0.03em;margin:0 0 8px}
.muted{color:#66726F}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin:32px 0}
.card{background:#F0F5F4;border-radius:20px;padding:20px}
.card.dark{background:#121417;color:#fff}
.big{font-size:40px;font-weight:380;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:14px}
th{font-size:12px;color:#66726F;text-align:left;font-weight:450;padding:0 8px 8px 0}
td{padding:10px 8px 10px 0;border-top:1px solid #DCE5E3;vertical-align:top}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px}
code{font-size:12px;color:#3D4744;word-break:break-all}
"""
DOT = {"malicious": "#E0466E", "suspicious": "#E9A23B", "clean": "#9FE3B4", "skipped": "#DCE5E3"}


def write_report(target: Path, scan: dict, results: list[dict], engine: dict) -> tuple[Path, Path]:
    target = Path(target)
    if target.suffix.lower() != ".html":
        target = target.with_suffix(".html")
    json_path = target.with_suffix(".json")
    json_path.write_text(json.dumps({"scan": scan, "engine": engine, "results": results}, indent=2), encoding="utf-8")

    e = html.escape
    order = {"malicious": 0, "suspicious": 1, "skipped": 2, "clean": 3}
    rows = []
    for r in sorted(results, key=lambda r: order.get(r["verdict"], 9)):
        score = "—" if r.get("ml_score") is None else f"{r['ml_score']:.2f}"
        why = "; ".join(f"{s['label']} ({s['contribution']:+.2f})" for s in r.get("signals", [])[:3])
        rows.append(
            f"<tr><td>{e(r['path'])}<br><code>{e(r.get('sha256') or '')}</code></td>"
            f"<td><span class='dot' style='background:{DOT.get(r['verdict'], '#ccc')}'></span>{e(r['verdict'].title())}</td>"
            f"<td>{e(' + '.join(r.get('caught_by') or []) or '—')}</td><td>{score}</td>"
            f"<td>{e(r.get('family') or '—')}</td><td class='muted'>{e(r.get('reason') or '')}{('<br>' + e(why)) if why else ''}</td></tr>")
    found = scan.get("malicious", 0) + scan.get("suspicious", 0)
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sentinel scan report #{scan['id']}</title>
<style>{STYLE}</style></head><body>
<h1>{found} {'threat' if found == 1 else 'threats'} found</h1>
<p class="muted">{e(str(scan.get('kind', '')).title())} scan · started {e(str(scan.get('started_at')))} · finished {e(str(scan.get('finished_at')))}<br>
Model {e(str(engine.get('model')))} · {engine.get('rule_count')} YARA rules · {engine.get('hash_count'):,} known-bad hashes ·
thresholds {engine['thresholds']['t_low']:.3f} / {engine['thresholds']['t_high']:.3f}{'' if engine['thresholds']['calibrated'] else ' (uncalibrated)'}</p>
<div class="cards">
<div class="card"><div>Scanned</div><div class="big">{scan.get('files_scanned', 0):,}</div></div>
<div class="card dark"><div>Malicious</div><div class="big">{scan.get('malicious', 0):,}</div></div>
<div class="card"><div>Suspicious</div><div class="big">{scan.get('suspicious', 0):,}</div></div>
<div class="card"><div>Clean</div><div class="big">{scan.get('clean', 0):,}</div></div>
</div>
<table><thead><tr><th>File</th><th>Verdict</th><th>Caught by</th><th>ML score</th><th>Family</th><th>Why</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""
    target.write_text(page, encoding="utf-8")
    return target, json_path
