"""Step 3 (spec §7): metrics and figures for the report. No training.

Reads data/eval/scores_test.npz + split.npz (run score_testset.py and calibrate.py first) and
reports on the HELD-OUT half only:

  * ROC-AUC; TPR at 1% and 0.1% FPR (paper baseline: AUC 0.9949, TPR 94.48% at 1% FPR)
  * confusion matrix, precision, recall, F1 at T_HIGH (and at T_LOW)
  * results per file type and per week (concept drift inside the test period)
  * the challenge set (evasive malware) detection rate, if scored
  * family-name recovery accuracy, if map_families.py ran
  * scan speed per file on real benign PEs (--speed-dir, default C:\\Windows\\System32)
  * layer comparison on the local demo set (--demo-dir, see make_demo_set.py)

Writes docs/report/figures/*.png, docs/report/results.md and data/eval/metrics.json.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
EVAL = ROOT / "data" / "eval"
FIG = ROOT / "docs" / "report" / "figures"

# UI palette (spec §10.2) so the report matches the app
INK, MUTED, LINE, MIST, MINT, LIME = "#121417", "#66726F", "#DCE5E3", "#F0F5F4", "#CFE6E5", "#DDF45B"
THREAT, CLEAN, SUSPICIOUS, AI = "#E0466E", "#9FE3B4", "#E9A23B", "#A99BF5"
PAPER_AUC, PAPER_TPR1 = 0.9949, 0.9448


def style():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "figure.facecolor": "white", "axes.facecolor": "white", "axes.edgecolor": LINE,
        "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED, "text.color": INK,
        "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": MIST,
        "grid.linewidth": 1, "font.size": 11, "axes.titlesize": 13, "axes.titleweight": "medium",
        "legend.frameon": False, "savefig.dpi": 160, "savefig.bbox": "tight",
    })
    return plt


def tpr_at(fpr, tpr, target):
    return float(np.interp(target, fpr, tpr))


def metrics_at(y, s, t):
    from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
    p = (s >= t).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"threshold": float(t), "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
            "tpr": tp / (tp + fn), "fpr": fp / (fp + tn),
            "precision": float(precision_score(y, p, zero_division=0)),
            "recall": float(recall_score(y, p)), "f1": float(f1_score(y, p))}


def fig_roc(plt, fpr, tpr, auc, t_points):
    fig, ax = plt.subplots(figsize=(6.4, 4.6))
    ax.plot(fpr, tpr, color=INK, lw=2, label=f"EMBER2024 PE detector (AUC {auc:.4f})")
    for name, (x, y_), c in t_points:
        ax.scatter([x], [y_], s=60, color=c, edgecolor=INK, zorder=5, label=name)
    ax.set_xscale("log")
    ax.set_xlim(1e-4, 1)
    ax.set_ylim(0.5, 1.001)
    ax.set_xlabel("False-positive rate (log scale)")
    ax.set_ylabel("True-positive rate (malware caught)")
    ax.set_title("ROC on the held-out half of the EMBER2024 PE test set")
    ax.legend(loc="lower right", fontsize=9)
    fig.savefig(FIG / "roc.png")
    plt.close(fig)


def fig_hist(plt, y, s, t_low, t_high):
    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    bins = np.linspace(0, 1, 51)
    ax.hist(s[y == 0], bins=bins, color=CLEAN, label="Benign", alpha=0.95)
    ax.hist(s[y == 1], bins=bins, color=THREAT, label="Malicious", alpha=0.75)
    ax.set_yscale("log")
    for t, name, c in ((t_low, "T_LOW (5% FPR)", SUSPICIOUS), (t_high, "T_HIGH (1% FPR)", INK)):
        ax.axvline(t, color=c, lw=1.5, ls="--")
        ax.text(t, ax.get_ylim()[1] * 0.6, f" {name}", color=c, fontsize=9, rotation=90, va="top")
    ax.set_xlabel("Detector score")
    ax.set_ylabel("Files (log scale)")
    ax.set_title("Score distribution by true label")
    ax.legend(loc="upper center")
    fig.savefig(FIG / "score_histogram.png")
    plt.close(fig)


def fig_confusion(plt, m):
    fig, ax = plt.subplots(figsize=(4.6, 4.0))
    cells = np.array([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
    colors = [[MIST, MINT], [MINT, MIST]]
    for i in range(2):
        for j in range(2):
            ax.add_patch(plt.Rectangle((j, 1 - i), 1, 1, color=colors[i][j], ec="white", lw=4))
            ax.text(j + 0.5, 1.5 - i, f"{cells[i, j]:,}", ha="center", va="center", fontsize=16, color=INK)
    ax.set_xlim(0, 2); ax.set_ylim(0, 2)
    ax.set_xticks([0.5, 1.5], ["Predicted benign", "Predicted malicious"])
    ax.set_yticks([1.5, 0.5], ["Benign", "Malicious"])
    ax.grid(False)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_title(f"Confusion matrix at T_HIGH = {m['threshold']:.3f}")
    fig.savefig(FIG / "confusion_t_high.png")
    plt.close(fig)


def fig_weeks(plt, weeks, rows):
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    x = np.arange(len(weeks))
    ax.plot(x, [r["tpr"] for r in rows], color=INK, marker="o", lw=2, label="Malware caught (TPR)")
    ax2 = ax.twinx()
    ax2.bar(x, [r["fpr"] for r in rows], color=LIME, alpha=0.9, width=0.6, label="False alarms (FPR)")
    ax2.set_ylim(0, max(0.05, max(r["fpr"] for r in rows) * 3))
    ax2.grid(False)
    ax2.spines["right"].set_visible(True)
    ax.set_zorder(ax2.get_zorder() + 1); ax.patch.set_visible(False)
    ax.set_xticks(x, [str(w) for w in weeks])
    ax.set_xlabel("Test week (EMBER2024 week id)")
    ax.set_ylabel("TPR at T_HIGH")
    ax2.set_ylabel("FPR at T_HIGH", color=MUTED)
    ax.set_title("Detection by week: drift within the test period")
    h1, l1 = ax.get_legend_handles_labels(); h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, loc="lower left", fontsize=9)
    fig.savefig(FIG / "by_week.png")
    plt.close(fig)


def scan_speed(speed_dir: Path, n: int = 200) -> dict | None:
    from engine.pe_facts import is_pe
    from engine.scanner import Engine
    if not speed_dir.is_dir():
        return None
    files = []
    for p in sorted(speed_dir.iterdir()):
        if p.suffix.lower() in (".exe", ".dll") and p.is_file() and p.stat().st_size < 50 * 1024 * 1024:
            try:
                with open(p, "rb") as fh:
                    head = fh.read(4096)
                if is_pe(head):
                    files.append(p)
            except OSError:
                continue
        if len(files) >= n:
            break
    if not files:
        return None
    engine = Engine()
    times, ml_times, scores, sizes = [], [], [], []
    ml_scan = engine.ml.scan

    def timed_ml(*a, **k):  # time the ML layer inside the one real scan
        t = time.perf_counter()
        try:
            return ml_scan(*a, **k)
        finally:
            ml_times.append(time.perf_counter() - t)
    engine.ml.scan = timed_ml
    for p in files:
        try:
            t = time.perf_counter(); r, _ = engine.scan_file(p); times.append(time.perf_counter() - t)
            sizes.append(p.stat().st_size)
            if r.ml_score is not None:
                scores.append(r.ml_score)
        except OSError:
            continue
    flagged = sum(s >= engine.cfg.t_low for s in scores)
    return {"folder": str(speed_dir), "files": len(times),
            "mean_ms": 1000 * statistics.mean(times), "median_ms": 1000 * statistics.median(times),
            "p95_ms": 1000 * sorted(times)[int(0.95 * (len(times) - 1))],
            "ml_mean_ms": 1000 * statistics.mean(ml_times),
            "mean_kb": statistics.mean(sizes) / 1024,
            "ms_per_mb": 1000 * sum(times) / (sum(sizes) / 2**20),
            "benign_flagged_at_t_low": flagged, "benign_flagged_at_t_high": sum(s >= engine.cfg.t_high for s in scores)}


def layer_table(demo_dir: Path) -> list[dict] | None:
    from engine.scanner import Engine
    if not demo_dir.is_dir():
        return None
    engine = Engine()
    rows = []
    for p in sorted(demo_dir.iterdir()):
        if not p.is_file():
            continue
        r, _ = engine.scan_file(p)
        L = {l.layer: l for l in r.layers}
        rows.append({"file": p.name, "verdict": r.verdict.value,
                     "hash": "hit" if L["hash"].hit else "—",
                     "yara": L["yara"].detail if L["yara"].hit else "—",
                     "ml": L["ml"].detail if L["ml"].skipped else f"{L['ml'].score:.2f}",
                     "caught_by": " + ".join(r.caught_by) or "—"})
    return rows


def main() -> None:
    from sklearn.metrics import roc_auc_score, roc_curve
    from engine.config import load_config
    default_speed = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    ap = argparse.ArgumentParser()
    ap.add_argument("--speed-dir", default=str(default_speed))
    ap.add_argument("--speed-n", type=int, default=200, help="benign PEs to time")
    ap.add_argument("--demo-dir", default=r"C:\SentinelTest")
    ap.add_argument("--markdown-only", action="store_true", help="rewrite results.md from data/eval/metrics.json")
    args = ap.parse_args()

    cfg = load_config()
    if args.markdown_only:
        write_markdown(json.loads((EVAL / "metrics.json").read_text()), cfg)
        return
    t_high, t_low = cfg.t_high, cfg.t_low
    FIG.mkdir(parents=True, exist_ok=True)
    plt = style()

    d = np.load(EVAL / "scores_test.npz")
    split = np.load(EVAL / "split.npz")
    held = split["heldout"]
    y, s = d["label"][held].astype(int), d["score"][held]
    ftype, week = d["file_type"][held], d["week"][held]

    fpr, tpr, _ = roc_curve(y, s)
    auc = float(roc_auc_score(y, s))
    at_high, at_low = metrics_at(y, s, t_high), metrics_at(y, s, t_low)
    out: dict = {
        "heldout_rows": int(len(y)), "malicious_share": float(y.mean()),
        "roc_auc": auc, "tpr_at_1pct_fpr": tpr_at(fpr, tpr, 0.01), "tpr_at_0_1pct_fpr": tpr_at(fpr, tpr, 0.001),
        "paper": {"roc_auc": PAPER_AUC, "tpr_at_1pct_fpr": PAPER_TPR1},
        "t_high": at_high, "t_low": at_low,
    }

    per_type = {}
    for t in sorted(set(ftype.tolist())):
        m = ftype == t
        if m.sum() and len(set(y[m].tolist())) == 2:
            per_type[t] = {"rows": int(m.sum()), "auc": float(roc_auc_score(y[m], s[m])),
                           **{k: metrics_at(y[m], s[m], t_high)[k] for k in ("tpr", "fpr", "precision")}}
    out["per_file_type"] = per_type

    weeks = sorted(set(week.tolist()))
    week_rows = [{"week": int(w), **{k: metrics_at(y[week == w], s[week == w], t_high)[k] for k in ("tpr", "fpr")}}
                 for w in weeks]
    out["per_week"] = week_rows

    fig_roc(plt, fpr, tpr, auc, [
        ("T_HIGH (1% FPR target)", (max(at_high["fpr"], 1e-4), at_high["tpr"]), LIME),
        ("T_LOW (5% FPR target)", (max(at_low["fpr"], 1e-4), at_low["tpr"]), SUSPICIOUS)])
    fig_hist(plt, y, s, t_low, t_high)
    fig_confusion(plt, at_high)
    fig_weeks(plt, weeks, week_rows)

    ch = EVAL / "scores_challenge.npz"
    if ch.exists():
        c = np.load(ch)
        cs = c["score"][c["label"] == 1]
        out["challenge"] = {"malicious_rows": int(len(cs)), "caught_at_t_high": float((cs >= t_high).mean()),
                            "caught_at_t_low": float((cs >= t_low).mean())}

    fm = EVAL / "family_map.json"
    if fm.exists():
        out["family"] = json.loads(fm.read_text())

    sp = scan_speed(Path(args.speed_dir), args.speed_n)
    if sp:
        out["scan_speed"] = sp
    lt = layer_table(Path(args.demo_dir))
    if lt:
        out["layer_table"] = lt

    (EVAL / "metrics.json").write_text(json.dumps(out, indent=2))
    write_markdown(out, cfg)
    print(json.dumps({k: v for k, v in out.items() if k not in ("per_week", "layer_table")}, indent=2))
    print(f"figures in {FIG}; summary in docs/report/results.md")


def pct(x, d=2):
    return f"{100 * x:.{d}f}%"


def write_markdown(m: dict, cfg) -> None:
    h, l = m["t_high"], m["t_low"]
    lines = [
        "# Evaluation results", "",
        "Generated by `scripts/evaluate.py`. Everything is measured on the held-out half of the EMBER2024 PE test set "
        "(Win32 + Win64 + .NET); thresholds were picked on the other half by `scripts/calibrate.py`.", "",
        f"Held-out rows: **{m['heldout_rows']:,}** ({pct(m['malicious_share'], 1)} malicious).", "",
        "## Headline", "",
        "| Metric | Sentinel (pretrained EMBER2024 PE model) | EMBER2024 paper |", "|---|---|---|",
        f"| ROC-AUC | {m['roc_auc']:.4f} | {m['paper']['roc_auc']:.4f} |",
        f"| TPR at 1% FPR | {pct(m['tpr_at_1pct_fpr'])} | {pct(m['paper']['tpr_at_1pct_fpr'])} |",
        f"| TPR at 0.1% FPR | {pct(m['tpr_at_0_1pct_fpr'])} | — |", "",
        "## At the app's thresholds", "",
        "| | T_HIGH (malicious) | T_LOW (suspicious) |", "|---|---|---|",
        f"| Threshold | {h['threshold']:.4f} | {l['threshold']:.4f} |",
        f"| Malware caught (TPR / recall) | {pct(h['tpr'])} | {pct(l['tpr'])} |",
        f"| False alarms (FPR) | {pct(h['fpr'])} | {pct(l['fpr'])} |",
        f"| Precision | {pct(h['precision'])} | {pct(l['precision'])} |",
        f"| F1 | {h['f1']:.4f} | {l['f1']:.4f} |",
        f"| TP / FP / TN / FN | {h['tp']:,} / {h['fp']:,} / {h['tn']:,} / {h['fn']:,} | "
        f"{l['tp']:,} / {l['fp']:,} / {l['tn']:,} / {l['fn']:,} |", "",
        "![ROC](figures/roc.png)", "", "![Score histogram](figures/score_histogram.png)", "",
        "![Confusion matrix](figures/confusion_t_high.png)", "",
        "## By file type (at T_HIGH)", "", "| Type | Rows | AUC | TPR | FPR | Precision |", "|---|---|---|---|---|---|",
    ]
    for t, r in m["per_file_type"].items():
        lines.append(f"| {t} | {r['rows']:,} | {r['auc']:.4f} | {pct(r['tpr'])} | {pct(r['fpr'])} | {pct(r['precision'])} |")
    lines += ["", "## By week (concept drift inside the test period)", "",
              "![By week](figures/by_week.png)", ""]
    if "challenge" in m:
        c = m["challenge"]
        lines += ["## Challenge set (evasive malware)", "",
                  f"{c['malicious_rows']:,} malicious files that evaded many commercial engines. "
                  f"Caught at T_HIGH: **{pct(c['caught_at_t_high'])}**; at T_LOW (suspicious or worse): "
                  f"**{pct(c['caught_at_t_low'])}**.", ""]
    if "family" in m:
        f = m["family"]
        lines += ["## Family names", "",
                  f"The pretrained family model has {f['classes']} classes but ships no names. Names were recovered by "
                  f"majority vote on {f['sample']:,} labelled malicious test files ({f['named']} classes named). "
                  f"Held-out top-1 accuracy of the recovered names: **{pct(f['heldout_top1_accuracy'], 1)}** "
                  f"(always guessing the most common family: {pct(f['majority_baseline_accuracy'], 1)}). "
                  "The UI therefore labels it a best guess.", ""]
    if "scan_speed" in m:
        sp = m["scan_speed"]
        lines += ["## Scan speed", "",
                  f"{sp['files']} benign PE files from `{sp['folder'].replace(str(Path.home()), '~')}` (mean size {sp['mean_kb']:,.0f} KB): mean "
                  f"**{sp['mean_ms']:.0f} ms** per file (median {sp['median_ms']:.0f} ms, p95 {sp['p95_ms']:.0f} ms, "
                  f"about {sp['ms_per_mb']:,.0f} ms per MB), of which ML feature extraction + scoring is "
                  f"{sp['ml_mean_ms']:.0f} ms. Times are single-threaded; the app scans with a worker pool. Of these benign files, {sp['benign_flagged_at_t_low']} scored "
                  f"above T_LOW and {sp['benign_flagged_at_t_high']} above T_HIGH.", ""]
    if "layer_table" in m:
        lines += ["## Layer comparison on the demo set", "",
                  "| File | Hash | YARA | ML | Caught by | Verdict |", "|---|---|---|---|---|---|"]
        for r in m["layer_table"]:
            lines.append(f"| {r['file']} | {r['hash']} | {r['yara']} | {r['ml']} | {r['caught_by']} | {r['verdict']} |")
        lines.append("")
    lines += ["## Reading these numbers", "",
              "* **Why above the paper's figures?** The paper's 0.9949 AUC / 94.48% TPR is for the model evaluated on its "
              "whole test set. Here the same pretrained model is scored on the labelled Win32, Win64 and .NET rows only, and "
              "metrics come from one half while thresholds come from the other. Treat the paper number as the reference and "
              "ours as a consistency check, not an improvement: nothing was trained.",
              "* **Thresholds are low.** T_HIGH sits near 0.63, not 0.85: the model's scores are not calibrated "
              "probabilities, so the 1% / 5% false-positive targets decide the cut-offs, not the score itself.",
              "* **The challenge set is where it hurts.** Evasive malware is caught far less often than ordinary test malware, "
              "which is why the YARA and hash layers and the suspicious band matter.",
              "* **Real benign files are harder than EMBER's benign files.** If the scan-speed folder was not a real Windows "
              "System32 (on Linux it is Wine's re-implemented DLLs), its false-alarm count reflects unusual builds, not "
              "Windows itself. Re-run `scripts/evaluate.py` on Windows for the System32 figure the spec asks for.",
              ""]
    (ROOT / "docs" / "report" / "results.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
