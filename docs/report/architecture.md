# Architecture

Material for report sections 3–4. Numbers in this folder come from `scripts/evaluate.py` (see `results.md`).

## Layers

```
                file on disk
                     │
        ┌────────────┼──────────────────────────┐
        ▼            ▼                          ▼
  1. Hash DB    2. YARA rules             3. ML detector
  SHA-256 vs    rules/*.yar (EICAR,       EMBER2024 LightGBM, 2,568 features
  known-bad     packers, script           (thrember) → score 0–1. PE files only;
  hashes        droppers, community)      SHAP group contributions explain it
        │            │                          │
        └────────────┴────────────┬─────────────┘
                                  ▼
                          decision logic (engine/decision.py)
                                  │  verdict is final here
                                  ▼
                   4. AI analyst (optional, flagged files only)
                   structured evidence → JSON report (summary, behaviour,
                   recommendation, confidence). Stored separately; never read
                   back by the decision logic.
```

| Layer | Strength | Blind spot |
|---|---|---|
| Hash database | Zero false positives, instant | Any byte change defeats it |
| YARA | Precise for known patterns, works on any file type (scripts, EICAR) | Only finds what someone wrote a rule for |
| ML detector | Generalises to new PE malware | PE only; has a false-positive rate; can be evaded |
| AI analyst | Explains in plain English | Can be wrong or manipulated, so it has no vote |

## Decision logic

Evaluated in order; first match wins (`engine/decision.py`, table-tested in `tests/test_decision.py`):

1. Hash hit → **malicious**.
2. YARA rule with `severity = "high"` → **malicious**.
3. ML score ≥ T_HIGH → **malicious**.
4. ML score ≥ T_LOW, or any other YARA hit → **suspicious**.
5. Otherwise → **clean**. Files that could not be read are **skipped**, as is a program too
   large for the ML check that nothing else flagged.

A file the user marked as safe (allowlist by SHA-256) is clean unless its hash is a known-bad hit.

T_HIGH and T_LOW are chosen by `scripts/calibrate.py` on one half of the EMBER2024 test set: T_HIGH for a 1 %
false-positive rate on benign files, T_LOW for 5 %. Metrics are reported on the other half.

## Explanations

For flagged PE files, `engine/explain.py` runs LightGBM's built-in TreeSHAP (`pred_contrib=True`; checked to
match `shap.TreeExplainer` exactly) and sums contributions per EMBER feature group (imports, section, byte
entropy, header …). Contributions are rescaled from log-odds to probability points so they add up to
`score − base rate`. Each group is labelled in plain words, using concrete facts from `pefile` where possible
("Packed code section (entropy 7.6)", "Imports for writing into other processes").

## Families

The pretrained family model ships without class names. `scripts/map_families.py` recovers them by majority
vote of the true labels of test samples predicted into each class, and measures the accuracy of that mapping on
held-out samples. Hash and YARA family names take priority; the ML family is always labelled *best guess*.

## Process / threads

* `app.py` opens a frameless pywebview window over `ui/index.html` with `api.bridge.Api` as the JS API.
* Scans run on a worker thread with a thread pool (`[scan] workers`); progress is pushed to the UI at most every
  100 ms through `window.evaluate_js`.
* The analyst runs lazily on its own thread when the user opens a flagged file, and pushes `onAnalystReady`.
* SQLite (`data/sentinel.sqlite`) keeps scans, results, the quarantine index and the allowlist.
* Quarantine: Fernet-encrypted blobs in `%LOCALAPPDATA%\Sentinel\vault`, the original deleted after an fsync;
  restore decrypts back to the original path. Items auto-delete after 30 days.
* Downloads watcher (`engine/watcher.py`, watchdog): debounced 2 s, ignores partial downloads (`.crdownload`,
  `.part`, `.tmp`), scans new files in the background.

## Privacy

The cloud LLM receives the verdict, layer results, top signals, PE facts, the file name and, for programs, up
to 30 printable strings (80 characters each). For scripts, documents and other non-programs those strings are
the file's own content, so they are sent only if `[analyst] send_file_text` is on (off by default); then a
flagged script's first 3,000 characters go too, which for a short script is the whole file. Without an API key
nothing leaves the machine. With one, a request is made when the user opens a flagged file.
