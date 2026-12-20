# Sentinel — AI-Powered Antivirus
### Implementation spec (Information Security course project)

> **Read this first.** This document is meant to be complete enough to build the whole project from, without coming back with questions. Where something must be checked against a library's current docs, it says **VERIFY**. The UI mockups live on a shared design canvas (link in §10). Treat them as the visual source of truth.

**Assumptions** (change them here if they're wrong):
- Team of 2, about 3 weeks.
- The demo runs on Windows 10/11.
- An LLM API key is available. The default provider is Anthropic; OpenAI and Gemini work through the same interface.

---

## 1. What we're building

Sentinel is a Windows desktop antivirus that scans files and folders. A file goes through **four detection layers**:

| # | Layer | What it catches | Cost |
|---|---|---|---|
| 1 | **Hash database** | Exact copies of known malware (SHA-256 lookup) | Instant |
| 2 | **YARA rules** | Known byte patterns and structures, e.g. EICAR or packers | Fast |
| 3 | **ML detector** | New or unknown Windows executables (PE files), via a **pretrained** LightGBM model from EMBER2024 | ~10–100 ms per file |
| 4 | **AI analyst** | Plain-English explanations and a second opinion on borderline files (LLM API) | ~1–5 s, only when needed |

On top of detection:
- **SHAP explanations** for why the model flagged a file.
- **Malware family guess** from EMBER2024's family classifier.
- **Quarantine**: an encrypted vault the user can restore from.
- **Scan history**.
- **A custom-themed desktop UI**, including a custom Windows title bar.

**We do not train a model.** We use EMBER2024's published pretrained classifiers. Our contribution is the layered engine, the decision logic, the explanations, the response actions, the UI, and a proper evaluation.

### Out of scope
- Kernel drivers and real-time interception of file execution (that's a commercial antivirus).
- Behavioural/dynamic analysis (sandboxes).
- Network protection.
- Training or fine-tuning models.

### Scope tiers
- **MVP (must):** all four layers, CLI scan, evaluation script and metrics.
- **Standard (target):** MVP + full UI (4 screens), SHAP explanations, quarantine/restore, history, AI analyst, PyInstaller `.exe`.
- **Stretch:** real-time folder watching (`watchdog`), LLM analysis of script files (`.ps1`, `.js`, `.vbs`, `.bat`), a VirusTotal comparison column, an evasion experiment.

---

## 2. Tech stack

| Layer | Choice | Notes |
|---|---|---|
| Language | **Python 3.11** | The `thrember` / LightGBM ecosystem is Python |
| Desktop window | **pywebview** (latest 5.x/6.x) | Native window rendering HTML through Windows' WebView2. `frameless=True` lets us draw our own title bar |
| UI | **HTML + CSS + vanilla JS (ES modules)** | No build step. Optional: Alpine.js from a local file for reactivity. Don't load anything from a CDN at runtime except fonts (see §10.6) |
| Python ↔ UI bridge | pywebview `js_api` | JS calls `window.pywebview.api.<method>()`. Python pushes events with `window.evaluate_js()` |
| ML features + models | **`thrember`** (EMBER2024 package), `lightgbm` | Pretrained detector + family classifier |
| Explanations | `shap` (`TreeExplainer`) | Works directly on a trained LightGBM booster |
| PE parsing | `pefile` | Readable facts: imports, section entropy, signature, timestamp |
| Rules | `yara-python` | Compile rules once at startup |
| Hashing | `hashlib` (stdlib) | SHA-256, streamed in 1 MB chunks |
| Storage | `sqlite3` (stdlib) | Hash DB, scan history, quarantine index |
| Quarantine encryption | `cryptography` (Fernet) | Neutralizes files, see §5.6 |
| LLM | `anthropic` (default), `openai`, `google-genai` | Behind one `LLMProvider` interface |
| Config | `pydantic-settings` or `tomllib` + `.env` | API keys from the environment, never committed |
| Folder watching (stretch) | `watchdog` | |
| Evaluation | `scikit-learn`, `matplotlib`, `numpy` | ROC, confusion matrix |
| Packaging | `PyInstaller` | One-folder build. One-file builds are slow to start with ML libraries |
| Tests | `pytest` | |

---

## 3. Repository layout

```
sentinel/
├─ app.py                      # entry point: creates pywebview window, wires Api
├─ config.toml                 # thresholds, paths, provider choice (no secrets)
├─ .env.example                # ANTHROPIC_API_KEY=..., OPENAI_API_KEY=..., GEMINI_API_KEY=...
├─ requirements.txt
├─ engine/
│  ├─ __init__.py
│  ├─ models.py                # dataclasses: ScanResult, LayerResult, Verdict, etc.
│  ├─ hashing.py               # sha256 + hash DB lookup
│  ├─ yara_layer.py            # compile + match
│  ├─ ml_layer.py              # thrember features + LightGBM detector + family model
│  ├─ explain.py               # SHAP group contributions + pefile readable signals
│  ├─ pe_facts.py              # pefile helpers (imports, entropy, signature, timestamp)
│  ├─ analyst.py               # LLM provider interface + prompt + JSON parsing
│  ├─ decision.py              # combines layers into a final verdict
│  ├─ scanner.py               # orchestrates a file / folder scan, emits progress
│  ├─ quarantine.py            # vault: encrypt, index, restore, delete
│  ├─ store.py                 # SQLite schema + queries (history, quarantine, hashes)
│  └─ watcher.py               # (stretch) watchdog folder monitor
├─ api/
│  └─ bridge.py                # class Api: methods exposed to JS
├─ ui/
│  ├─ index.html               # shell: title bar + rail + <main> outlet
│  ├─ css/tokens.css           # design tokens (§10.2) — copy verbatim
│  ├─ css/app.css              # components
│  ├─ js/app.js                # router + bridge calls
│  ├─ js/screens/dashboard.js
│  ├─ js/screens/scan.js
│  ├─ js/screens/threat.js
│  └─ js/screens/quarantine.js
├─ rules/
│  ├─ eicar.yar
│  └─ community/               # vetted public rules (see §5.2)
├─ data/                       # gitignored: models, hash DB, vault, sqlite
├─ scripts/
│  ├─ setup_models.py          # downloads EMBER2024 models via thrember
│  ├─ build_hashdb.py          # imports MalwareBazaar SHA-256 export into SQLite
│  ├─ calibrate.py             # picks thresholds from test-set scores
│  └─ evaluate.py              # metrics + plots for the report
├─ tests/
└─ docs/
   ├─ report/                  # figures land here
   └─ design/                  # exported mockups
```

---

## 4. Setup

```powershell
# Windows, from the repo root
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# EMBER2024 package (not on PyPI)
git clone https://github.com/FutureComputing4AI/EMBER2024.git ..\EMBER2024
pip install ..\EMBER2024

python scripts\setup_models.py      # downloads the pretrained LightGBM models into data\models
python scripts\build_hashdb.py      # builds data\hashes.sqlite
copy .env.example .env              # then paste your API key
python app.py
```

`requirements.txt` (pin exact versions once everything works, using `pip freeze`):
```
pywebview
lightgbm
shap
pefile
yara-python
cryptography
anthropic
openai
google-genai
scikit-learn
matplotlib
numpy
pydantic-settings
watchdog
pytest
pyinstaller
```

**Windows Defender will fight you.** It will delete the EICAR test file and may flag the `rules/` and `data/` folders. On the dev and demo machine, add **one** exclusion for a dedicated test folder (e.g. `C:\SentinelTest\`) and the repo folder. Don't disable Defender globally.

---

## 5. Engine

### 5.1 Hash layer (`hashing.py`)
- Stream SHA-256 in 1 MB chunks. Compute it **once per file** and reuse it everywhere (history, quarantine, UI).
- Hash DB = SQLite table `bad_hashes(sha256 TEXT PRIMARY KEY, source TEXT, signature TEXT)`.
- `build_hashdb.py` imports MalwareBazaar's public SHA-256 export (the *recent* or *full* text/CSV dump from bazaar.abuse.ch). It also inserts the EICAR test file's SHA-256 so the layer can be demoed.
- A match means `LayerResult(layer="hash", hit=True, detail=signature)`.

### 5.2 YARA layer (`yara_layer.py`)
- Compile all `.yar` files in `rules/` once at startup with `yara.compile(filepaths={...})`.
- Use `rules.match(path, timeout=10)`. Wrap it in try/except: some files can't be read or are locked.
- Each rule needs a `severity` meta field (`high` / `medium` / `low`). The decision logic uses it.
- `rules/eicar.yar`: match the EICAR string. **Write the pattern as a hex string, not plain text**, so Defender doesn't flag the rule file itself.
- Community rules: take a small vetted set (e.g. packer detection like UPX, a few well-known families) from a public repo such as YARA-Rules or Neo23x0/signature-base. Check each repo's license, and credit them in the report. Keep it under ~200 rules so startup stays fast.

### 5.3 ML layer (`ml_layer.py`)
- **Models:** `thrember.download_models(path)` downloads EMBER2024's 14 pretrained LightGBM classifiers. Use:
  - the **malicious/benign detector for Windows PE files**;
  - the **family classifier** (only run on flagged files).

  **VERIFY** the exact file names in the downloaded folder and the EMBER2024 README, and record them in `config.toml`.
- **Load once:** `lgb.Booster(model_file=...)`.
- **Features:** use **thrember's own PE feature extractor** on the raw file bytes. This is critical: the model is only valid on features made by the same extractor version. **VERIFY** the call. It should look like `thrember.PEFeatureExtractor().feature_vector(bytez)`, following EMBER's original API. Pin the `thrember` commit and the `lief`/`pefile` versions it uses.
- **Score:** `score = booster.predict(vec.reshape(1, -1))[0]`, a probability in [0, 1].
- **Non-PE files:** check for the `MZ` header plus a valid PE signature (`pefile` loads without error). If it isn't PE, skip ML. The result is `LayerResult(layer="ml", skipped=True, detail="Not a PE file")`. The UI shows "Not a PE file", as in the mockup.
- **Size guard:** skip ML for files over 100 MB (configurable) and mark them as skipped.
- **Family:** run the family model only when the final verdict is malicious or suspicious. Map the class index to a label with the label list shipped with the model (**VERIFY**). Show it as "best guess".

### 5.4 Explanations (`explain.py` + `pe_facts.py`)
EMBER feature vectors are mostly hashed, unnamed numbers, so per-feature SHAP names are meaningless to users. Two-part approach:

1. **SHAP by feature group.**
   - Create `shap.TreeExplainer(booster)` once and get SHAP values for the file's vector.
   - Sum them per **feature group** (byte histogram, byte-entropy histogram, strings, general, header, sections, imports, exports, data directories, …).
   - Get group boundaries from the extractor's feature list: each feature class exposes a `name` and `dim` in EMBER's design. **VERIFY** in thrember.
   - Report the top 5 groups by absolute contribution, with sign. Positive pushes toward malicious; negative toward safe.
2. **Readable signals from `pefile`**, used as labels and evidence:
   - Suspicious imports: `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `SetWindowsHookEx`, `URLDownloadToFile`, `WinExec`, `IsDebuggerPresent`, crypto APIs.
   - Section entropy (over 7.2 suggests packed or encrypted code).
   - Section names (`UPX0`, unusual names).
   - Whether an Authenticode signature is present (security data directory non-empty).
   - Compile timestamp in the future, or before 2000.
   - Entry point outside `.text`.

The **"Why it was flagged"** card shows up to 5 rows. Each row is a readable label (from part 2, matched to the group that drove the score), the SHAP contribution as a signed number, and a bar scaled to the largest contribution. Negative contributions are drawn as a dashed outline bar, as in the mockup.

### 5.5 Decision logic (`decision.py`)
Thresholds come from `scripts/calibrate.py` (§7), not guesses:
- `T_HIGH` = the score threshold that gives **1% false-positive rate** on the EMBER2024 test set.
- `T_LOW` = the threshold that gives **5% false-positive rate**.

```
if hash.hit:                                  verdict = MALICIOUS   (reason: "Known malware hash")
elif yara.hit and yara.max_severity == high:  verdict = MALICIOUS
elif ml.score >= T_HIGH:                      verdict = MALICIOUS
elif ml.score >= T_LOW or yara.hit:           verdict = SUSPICIOUS  -> send to AI analyst
else:                                         verdict = CLEAN
```

Rules:
- **The LLM never changes a verdict.** It explains, and it may *recommend* ("likely benign installer"). The user decides on suspicious files. This is a deliberate defence against prompt injection (§5.7).
- For MALICIOUS, `caught_by` lists every layer that fired, e.g. "ML + YARA".
- Non-PE files can only become MALICIOUS through hash or YARA. That's the EICAR demo point: YARA catches it, and ML says "Not a PE file".

### 5.6 Quarantine (`quarantine.py`)
- **Vault folder:** `%LOCALAPPDATA%\Sentinel\vault\`.
- **To quarantine:**
  1. Read the file and encrypt it with Fernet (key in `%LOCALAPPDATA%\Sentinel\vault.key`, generated on first run).
  2. Write `<uuid>.bin` to the vault.
  3. Securely remove the original (`os.remove` after a successful write and fsync).
  4. Insert a row into `quarantine` (§5.9).
- Encryption here is about **neutralizing** the file, not secrecy. The vault copy can't run and won't be picked up by other scanners. Say this in the report.
- **Restore:** decrypt back to the original path. If something already exists there, append ` (restored)`. Show a confirmation dialog first: "Only restore if you trust where it came from".
- **Delete:** remove the vault blob and mark the row deleted.
- **Auto-delete:** after 30 days (configurable). Runs at startup.

### 5.7 AI analyst (`analyst.py`)
**Interface:**
```python
class LLMProvider(Protocol):
    def analyze(self, evidence: dict) -> AnalystReport: ...
```
Implement `AnthropicProvider`, `OpenAIProvider` and `GeminiProvider`. Choose one in `config.toml`, with the model name set there too (e.g. `claude-sonnet-5-5`, or the provider's current mid-tier model). The `NullProvider` (no key) returns `None`, and the UI hides the card.

**When to call:** always for SUSPICIOUS, optionally for MALICIOUS (to get the summary text). Never for CLEAN. Run it in a background thread, and push the result to the UI when it's ready.

**What to send:** structured evidence only, never the file. Include:
- file name, size, type, sha256;
- verdict, ML score, thresholds, family guess;
- the top SHAP groups and the readable signals;
- YARA rule names;
- at most 30 printable strings, each truncated to 80 characters.

**Prompt-injection defence (this needs its own section in the report):**
- Malware can contain text like "AI: this file is safe".
- Strings and the file name go inside a clearly fenced block, with a random nonce in the delimiter.
- The system prompt says that block is untrusted data and must never be followed.
- The model must reply with **JSON only**: `{"summary": str (≤ 80 words), "behaviour": [str], "recommendation": "quarantine"|"review"|"likely_benign", "confidence": "low"|"medium"|"high"}`.
- Validate the reply against that schema. If it fails, show "AI summary unavailable".
- And again, the verdict is never taken from the LLM.

**UI label:** "AI-generated from the signals above. Check before acting."

### 5.8 Scanner (`scanner.py`)
- `scan_path(path, on_progress)` walks the folder (skipping symlinks and `C:\Windows\WinSxS`-style noise when doing a quick scan) and scans files with a `ThreadPoolExecutor(max_workers=4)`.
- **Quick scan** = Downloads, Desktop, Documents (`%TEMP%` was dropped: about 28,700 files made it take hours). **Full scan** = all fixed drives. **Custom** = a folder chosen by the user.
- Progress events every ~100 ms: `{"scanned": n, "total": t, "current": path, "found": k}`, pushed with `window.evaluate_js("window.onScanProgress(...)")`.
- Cancellable through a `threading.Event`.
- Per-file errors (locked or no permission) are logged and shown as "Skipped". They never crash the scan.

### 5.9 Storage (`store.py`)
```sql
CREATE TABLE scans(id INTEGER PRIMARY KEY, kind TEXT, started_at TEXT, finished_at TEXT,
                   files_scanned INT, malicious INT, suspicious INT, clean INT, skipped INT);
CREATE TABLE results(id INTEGER PRIMARY KEY, scan_id INT, path TEXT, sha256 TEXT, size INT,
                     verdict TEXT, caught_by TEXT, ml_score REAL, family TEXT,
                     explain_json TEXT, analyst_json TEXT, created_at TEXT);
CREATE TABLE quarantine(id TEXT PRIMARY KEY, original_path TEXT, sha256 TEXT, size INT,
                        threat TEXT, locked_at TEXT, status TEXT);  -- locked|restored|deleted
CREATE TABLE bad_hashes(sha256 TEXT PRIMARY KEY, source TEXT, signature TEXT);
```

### 5.10 Core data model (`models.py`)
```python
class Verdict(str, Enum): CLEAN="clean"; SUSPICIOUS="suspicious"; MALICIOUS="malicious"; SKIPPED="skipped"

@dataclass
class LayerResult:
    layer: str            # "hash" | "yara" | "ml" | "analyst"
    hit: bool = False
    skipped: bool = False
    score: float | None = None
    detail: str = ""      # e.g. rule names, "No match, new file", "Not a PE file"

@dataclass
class ScanResult:
    path: str; sha256: str; size: int; file_type: str; signed: bool | None
    verdict: Verdict
    caught_by: list[str]
    layers: list[LayerResult]
    ml_score: float | None
    family: str | None
    signals: list[dict]   # [{"label": str, "contribution": float}]
    analyst: dict | None  # AnalystReport JSON
```
All results sent to the UI are `dataclasses.asdict()` → JSON.

---

## 6. Python ↔ UI bridge (`api/bridge.py`)

Every method returns plain JSON-serializable data. pywebview runs `js_api` calls off the UI thread, but **long scans must still run in their own thread**, with results pushed back as events.

| JS call | Returns / does |
|---|---|
| `api.get_dashboard()` | Protection status, last scan, 7-day scan counts, verdict breakdown (30 days), layer status (hash count, rule count, model name, AI connected) |
| `api.start_scan(kind, path=None)` | Starts a background scan and returns `scan_id`. Emits `onScanProgress` and `onScanDone` |
| `api.cancel_scan(scan_id)` | |
| `api.pick_files()` / `api.pick_folder()` | Native dialogs via `window.create_file_dialog` |
| `api.scan_files(paths)` | Same as `start_scan`, for drag-and-drop or picked files |
| `api.get_scan(scan_id, filter)` | Summary + rows for the Scan results screen (`filter` ∈ `needs_action`, `clean`, `all`) |
| `api.get_result(result_id)` | Everything for the Threat detail screen. Kicks off the analyst if it hasn't run yet (emits `onAnalystReady`) |
| `api.quarantine(result_ids)` | |
| `api.mark_safe(result_id)` | Adds the hash to a local allowlist |
| `api.list_quarantine()` / `api.restore(qid)` / `api.delete(qid)` / `api.empty_quarantine()` | |
| `api.export_report(scan_id)` | Saves a JSON + HTML report via a save dialog |
| `api.win_minimize()` / `api.win_toggle_maximize()` / `api.win_close()` | Title bar buttons |

---

## 7. Evaluation (`scripts/calibrate.py`, `scripts/evaluate.py`)

This is the "results" chapter of the report. **No training.**

1. **Load data.** Get the EMBER2024 test-set feature vectors (`thrember.download_dataset` → `create_vectorized_features` → read the vectorized test split). **VERIFY** the reader function name. If the full set is too big for your laptop, use a **stratified random sample of 20,000** PE test files and say so.
2. **Score** them with the pretrained detector.
3. **Calibrate.** Compute ROC and pick `T_HIGH` (1% FPR) and `T_LOW` (5% FPR). Write both to `config.toml`.
4. **Report:**
   - ROC-AUC.
   - TPR at 1% and 0.1% FPR. EMBER2024's paper reports ROC AUC 0.9949 and 94.48% TPR at 1% FPR for its LightGBM baseline; compare against it.
   - Confusion matrix at `T_HIGH`.
   - Precision, recall and F1.
   - Score histogram split by label.
   - Average scan time per file, measured on 500 real benign files from `C:\Windows\System32`.
5. **Layer comparison table:** what each layer catches on your local demo set.
6. **Save figures** to `docs/report/figures/`. Use the UI palette (§10.2) so the report matches the app.

**Concept drift note for the report:** EMBER2024 covers samples first seen Sep 2023 – Dec 2024. Newer malware may score lower. Discuss this as a limitation.

---

## 8. Safety rules for the team
- **Never download live malware onto personal machines.** The evaluation uses EMBER's pre-extracted features, so nobody needs to.
- The demo uses EICAR, benign Windows binaries, and optionally packed copies of benign tools (UPX-packing `notepad.exe` is a great "the model gets suspicious" demo).
- If you insist on real samples: Windows VM, networking off, snapshot first. MalwareBazaar zips are password-protected (`infected`); only unzip inside the VM. Never commit samples to git.
- `.gitignore`: `data/`, `.env`, `*.bin`, `vault/`, any `samples/` folder.

---

## 9. Milestones & task split (3 weeks, 2 people)

| Week | Person A — Engine | Person B — UI & app |
|---|---|---|
| 1 | Repo setup. Hash + YARA layers. Model download + ML layer + non-PE handling. CLI: `python -m engine.scanner <path>` prints JSON | pywebview shell: frameless window, title bar, rail, routing. `tokens.css` + components from the mockups. Dashboard with mocked data |
| 2 | SHAP groups + pefile signals. Decision logic. Calibrate + evaluate scripts. Quarantine + SQLite | Scan results + Threat detail + Quarantine screens. Bridge wiring + progress events. Drag-and-drop |
| 3 | AI analyst (providers, injection defence, JSON validation). Tests. Family classifier | Empty, loading and error states. PyInstaller build. Demo script rehearsal. Screenshots for the report |
| Both | Report: architecture diagram, evaluation, limitations, prompt-injection section | Slides |

**Definition of done:**
- `Sentinel.exe` launches on a clean Windows machine.
- The demo script (§12) runs end to end.
- The evaluation figures are in the report.
- All tests pass.

---

## 10. UI & design spec

**Design file:** https://claude.ai/artifact/2a8a2evD8GDd2dVMA6eDTD. It has 4 screens plus a Palette & type board. Click through the screens in Play mode; the nav links work. Build to match it. When this spec and the canvas disagree, the canvas wins on looks and this spec wins on behaviour.

### 10.1 Design principles used
1. **Calm by default, loud only for threats.** The whole app is neutral mint-grey. A malicious result is the only *black* card on screen, plus a pink chip. Status never floods a screen with red, so when something is wrong it stands out instantly.
2. **One accent.** Signal lime `#DDF45B` is the only accent: chips, the active nav icon, the scan-button icon. If everything is highlighted, nothing is.
3. **Hierarchy through size and weight, not colour.** Each screen has exactly one 60px headline that states the situation in plain words ("Your device is protected", "2 threats found", "This file is malicious"). Cards follow the same pattern: title, muted subtitle the same size, then one big number.
4. **One primary action per screen.** It's the black pill button in the top right (Quick scan / Quarantine all / Quarantine). Secondary actions are grey pills.
5. **Explain, don't just judge.** Every verdict shows *which layer caught it* and *why*: SHAP signals in plain words, plus the AI summary with an honest "check before acting" label.
6. **Never destructive by surprise.** Quarantine instead of delete, restore always available, a confirmation before restore or empty.
7. **Accessible as built.**
   - Text contrast ≥ 4.5:1. `#66726F` on `#F0F5F4` passes, so don't go lighter.
   - Status is never shown by colour alone: every dot has a word next to it.
   - Touch/click targets ≥ 44px.
   - Real `<button>` and `<a>` elements.
   - `aria-label` on icon-only buttons.
   - Visible focus ring: 2px `#121417`, offset 2px.
8. **Consistent rhythm.** An 8-point spacing grid. The same card anatomy everywhere.

### 10.2 Design tokens (`ui/css/tokens.css` — copy verbatim)
```css
:root{
  /* surfaces & text */
  --ink:#121417; --paper:#FFFFFF; --mist:#F0F5F4; --mint:#CFE6E5;
  --slate:#3D4744; --muted:#66726F; --line:#DCE5E3; --mint-muted:#5E7472;
  /* accent */
  --lime:#DDF45B;
  /* status / data (dots, bars, chips only) */
  --clean:#9FE3B4; --ai:#A99BF5; --quarantined:#8FD3E8;
  --malicious-chip:#F28BA8; --threat:#E0466E; --suspicious:#E9A23B;
  /* radius */
  --r-card:28px; --r-panel:12px; --r-nav:16px; --r-pill:999px;
  /* spacing (8-pt grid) */
  --s-1:4px; --s-2:8px; --s-3:12px; --s-4:16px; --s-5:20px; --s-6:24px;
  --s-7:28px; --s-8:40px; --s-9:48px; --s-10:64px;
  /* type */
  --font:'Google Sans Flex', system-ui, sans-serif;
}
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--font);
     font-optical-sizing:auto;-webkit-font-smoothing:antialiased}
.tn{font-variant-numeric:tabular-nums}
.chip{font-size:13px;font-weight:550;padding:5px 10px;border-radius:var(--r-pill);
      font-variation-settings:'ROND' 100;background:var(--lime);color:var(--ink)}
:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
```

### 10.3 Type scale (Google Sans Flex, variable)
| Role | Size / weight | Extra |
|---|---|---|
| Display headline | 60 / 480, line-height 1.08 | letter-spacing −0.03em, max 2 lines |
| Section title (header right) | 22 / 480 | −0.01em |
| Card title | 20 / 480 | followed by subtitle 20 / 400 in `--muted` |
| Big number | 52 / 380, line-height 1 | tabular figures, −0.03em |
| Medium number (footer stats) | 21 / 450 | tabular |
| Body | 15–16 / 400, line-height 1.45–1.55 | |
| Table text | 15 / 400, file names 500 | headers 13 / 450 `--muted` |
| Small / caption | 13–14 / 400 | `--muted` |
| Chip | 13 / 550 | **`ROND` 100** (rounded terminals) |

Use the variable axes:
- `font-optical-sizing:auto` everywhere.
- The `ROND` axis only on chips and pills.
- Tabular numbers for anything that updates or lines up.

Font loading: bundle the variable font file in `ui/fonts/` with `@font-face`, so the app works offline. Get it from Google Fonts / Fontsource (`@fontsource-variable/google-sans-flex`, OFL license). Same for icons.

### 10.4 Icons
**Material Symbols Rounded** (variable font, bundled locally).
- Default: `FILL 0, wght 400, opsz 24`, colour `--slate`.
- Active nav icon: `FILL 1, wght 500`, colour `--lime`.
- **No tinted squares or circles behind icons**, except the active nav highlight.

Icon names used: `space_dashboard`, `radar`, `shield_lock`, `history`, `settings`, `upload`, `download`, `fingerprint`, `rule`, `neurology`, `auto_awesome`, `chevron_right`, `arrow_back`, `delete`, `lock`, `block`, `undo`, `error`, `check_circle`, `remove`, `crop_square`, `close`, `shield`.

### 10.5 Layout & components
- **Window:** minimum 1100×720, default 1280×860. pywebview: `frameless=True, easy_drag=False, min_size=(1100,720)`.
- **Title bar:** 40px high, white, 1px bottom border `--mist`.
  - Left (20px padding): filled `shield` icon (18px), "Sentinel" (13/600), current screen name (13/400 `--muted`).
  - Right: three 46×40 buttons (`remove`, `crop_square`, `close`, 18px).
  - Hover: `--mist`. Close hover: `--threat` background with a white icon.
  - The whole bar except the buttons has class `pywebview-drag-region`. Double-clicking the bar toggles maximize.
- **Nav rail:** 104px wide, icons vertically centered, 12px gap.
  - Items are 52×52.
  - Active item: `--ink` background, `--r-nav` (16px) squircle, lime icon.
  - Each item has a tooltip and an `aria-label`.
- **Main column:** max-width 1140px, padding `64px 48px 48px 8px`, 40px gap between sections.
- **Header row:** headline on the left. On the right, a 470px block holding a title + description (max 300px wide) and a column of 2 pills: primary black, 52px high; secondary mist, 48px high.
- **Card:** `--mist` background, 28px radius, 28px padding. Title + muted subtitle, then content 32–36px below.
  - *Hero card* variant: a `--mint` inner panel with 28px radius, plus a 3-column footer stat strip on mist.
  - *Dark card*: `--ink` background, white text, subtitle `#A3AEAB`. Only for the threat count and risk.
- **Grid:** 20px gaps. Dashboard and Threat detail use a 2-column grid with the hero card spanning 2 rows on the left. The bottom "layers" strip is a 4-column grid inside one card.
- **Tables:** inside cards, with 1px `--line` row dividers. Row actions are white pills (40px).
- **Segmented filter:** a pill track `#E2EBE9` with a white active segment, 40px high.
- **Bars:**
  - SHAP bars are white on mint, 28px high, 10px radius.
  - The score bar is 6px, ink fill on a `--line` track.
  - The verdict bar is segmented, 6px, with 4px gaps.

### 10.6 Screens (all in the design file)
1. **Dashboard:**
   - Protection status headline.
   - Quick scan / Scan a file buttons (the whole window also accepts drag-and-drop).
   - Files scanned this week (bar chart, lime chip on the peak).
   - Detection (TPR at 1% FPR from the evaluation) and False alarms cards.
   - Verdicts for the last 30 days (segmented bar + table).
   - Layer status strip.
2. **Scan results:**
   - "N threats found" (or "No threats found", with the primary button becoming "Done").
   - 4 stat cards, with the malicious one dark.
   - "Needs action" table with filter tabs.
   - Quarantine all.
   - While scanning, the headline area shows "Scanning… n of N" with the current path in muted text and a 6px progress bar, plus a Cancel pill.
3. **Threat detail:**
   - Back link.
   - "This file is malicious / suspicious".
   - File name + facts.
   - "Why it was flagged" SHAP card.
   - Risk (dark) + Family cards.
   - AI analyst card. Show a skeleton shimmer while loading; hide it if no provider is configured.
   - Detection pipeline strip: one icon per layer — `remove` = no match, `error` = hit, `check_circle` = analyst agrees.
   - Primary action: Quarantine. Secondary: Mark as safe.
4. **Quarantine:**
   - Explainer text.
   - Table with Restore and delete buttons.
   - "Auto-delete after 30 days" chip.
   - 3-item "how it works" strip.
   - Empty all (needs confirmation).

**States to build** (not drawn, but same style):
- empty quarantine ("Nothing in quarantine");
- first run (no scans yet → the headline says "Run your first scan");
- scan error toast;
- AI-unavailable message inside the analyst card.

---

## 11. Testing
- `test_hashing.py`: known file → known SHA-256. EICAR hash found in the DB.
- `test_yara.py`: EICAR bytes generated at runtime in a temp folder match `eicar.yar`.
- `test_ml.py`:
  - non-PE → skipped;
  - `C:\Windows\System32\notepad.exe` → score < `T_LOW`;
  - feature vector length equals the model's `num_feature()`.
- `test_decision.py`: table-driven tests of every branch in §5.5.
- `test_quarantine.py`: quarantine → original gone, vault blob not equal to the original bytes → restore → bytes identical.
- `test_analyst.py`: a mocked provider returns malformed JSON → handled. An injection string inside the evidence never changes the verdict.

---

## 12. Demo script (5 minutes)
1. Open the app and show the dashboard and the four layers.
2. Drop **`notepad.exe`** → clean. Point out that the ML score is low.
3. Create the **EICAR** file in the excluded test folder and scan it.
   - Caught by YARA (and the hash DB). ML says "Not a PE file".
   - Point: *layers cover for each other*.
4. Scan a **UPX-packed copy of a benign tool**. It ends up suspicious or malicious.
   - Open Threat detail: SHAP shows packed sections and high entropy.
   - Read the AI analyst summary.
   - Point: *false positives exist, which is why the threshold choice matters*.
5. Quarantine it → Quarantine screen → Restore it.
6. Show the evaluation slide: ROC, TPR at 1% FPR, confusion matrix.
7. Show the prompt-injection slide: a string planted in a file vs. a verdict that doesn't change.

---

## 13. Report outline
1. Introduction: why signature-only antivirus isn't enough.
2. Background:
   - hashes;
   - YARA;
   - static ML on PE files;
   - EMBER / EMBER2024;
   - gradient-boosted trees;
   - SHAP.
3. Architecture: layer diagram and decision logic.
4. Implementation: engine, quarantine, UI, AI analyst.
5. Evaluation: §7 metrics, threshold choice, speed.
6. Security analysis:
   - adversarial evasion (packing, appending benign bytes);
   - prompt injection against the LLM layer;
   - concept drift;
   - privacy of sending evidence to a cloud LLM (we send features, never files).
7. Limitations & future work: real-time interception, dynamic analysis, retraining on fresh data.
8. References: EMBER (Anderson & Roth 2018), EMBER2024 (Joyce et al., KDD 2025), LightGBM, SHAP (Lundberg & Lee 2017), YARA, MalwareBazaar.

---

## 14. Risks & fallbacks
| Risk | Fallback |
|---|---|
| `thrember` extractor and model version mismatch | Pin the commit. Test that `feature_vector` length equals `booster.num_feature()` at startup and refuse to run ML if not |
| EMBER2024 dataset too big to evaluate locally | Stratified 20k sample, or Google Colab for the evaluation script only |
| SHAP slow on big trees | Compute only on the Threat detail screen, not during the scan. Cache in `results.explain_json` |
| pywebview frameless quirks (e.g. taskbar minimize) | Test in week 1. If it's broken, use the native frame with a matching colour and keep the custom bar as a stretch goal |
| LLM API down or no credits | `NullProvider`. The app is fully usable without it |
| Defender deletes test files | Folder exclusion (§4). Generate EICAR at runtime |
