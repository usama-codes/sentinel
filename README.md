<img src="assets/icon.svg" width="64" height="64" alt="">

# Sentinel

AI-powered antivirus for Windows, built as an Information Security course project. Every file goes through four layers:

1. **Hash database** – SHA-256 against known-malware hashes (MalwareBazaar and EMBER2024 lists + EICAR).
2. **YARA rules** – EICAR, UPX packer, PowerShell/WSH droppers, Defender tampering, plus any community rules you drop in `rules/community/`.
3. **ML detector** – EMBER2024's pretrained LightGBM model on 2,568 static PE features, with SHAP explanations in plain words and a family best-guess.
4. **AI analyst** (optional) – an LLM (Anthropic, OpenAI or Gemini) explains flagged files in plain English. It receives the findings, the file name and short strings from programs (the text of scripts and documents only if you turn on `send_file_text`), and **cannot change a verdict**.

The full spec is in [`docs/Sentinel_Implementation_Spec.md`](docs/Sentinel_Implementation_Spec.md).
The UI follows the design canvas: https://claude.ai/artifact/FjCtXdgPFa1DCiHsJ1HB8b. Screenshots below use the browser mock data.

| Dashboard | Threat detail |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Threat detail](docs/screenshots/threat.png) |
| **Scan results** | **Quarantine** |
| ![Scan results](docs/screenshots/scan.png) | ![Quarantine](docs/screenshots/quarantine.png) |

## Results

The pretrained EMBER2024 ML model on its own (not all four layers together), on a held-out half of the
EMBER2024 Win32, Win64 and .NET test set (540,000 files). Details in [`docs/report/results.md`](docs/report/results.md).

| Metric | Result |
|---|---|
| ROC-AUC | 0.9982 |
| Malware caught at 1% false alarms | 96.8% |
| Malware caught at 0.1% false alarms | 88.7% |
| Evasive malware (challenge set) caught as malicious | 54.6% |
| Evasive malware caught as suspicious or malicious (about 5% false alarms) | 88.0% |
| Family name accuracy (best guess) | 65.4% |

## Setup (Windows, Python 3.11)

```powershell
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# EMBER2024 package (not on PyPI). Pinned to commit 0ef753e.
git clone https://github.com/FutureComputing4AI/EMBER2024.git ..\EMBER2024
git -C ..\EMBER2024 checkout 0ef753e81d98bf209f71b03cd331dfc190b5b54d
pip install ..\EMBER2024

python scripts\setup_models.py --all     # PE detector (4 MB) + family model (460 MB)
python scripts\build_hashdb.py           # EICAR only; see "Known-bad hashes" below for real ones
python app.py                            # --debug opens devtools
```

**Known-bad hashes.** These are lists of fingerprints, not malware. Get the "full data dump (CSV)" from
[MalwareBazaar](https://bazaar.abuse.ch/export/) (free Auth-Key) into `data\bazaar\`, and the EMBER2024 zips
(see Evaluation) into `data\ember\`, then run:

```powershell
python scripts\build_hashdb.py data\bazaar\full.csv.zip --ember data\ember
python scripts\replay_demo.py     # real malware records through the hash, ML and SHAP steps, no malware files
```

The EMBER2024 hashes are the evaluation test set, so don't report detection rates on it with the hash layer on.
The Results table above is the ML model alone.

**AI analyst (optional).** Copy `.env.example` to `.env` and set `GEMINI_API_KEY` (or `ANTHROPIC_API_KEY` /
`OPENAI_API_KEY` and change `[analyst] provider` in `config.toml`). Without a key the analyst card is hidden and
nothing leaves the machine. Settings shows whether it is connected.

Other entry points:

* CLI scan: `python -m engine.scanner <file-or-folder>` (or `Sentinel.exe --scan <path>` in a build) prints JSON.
* Tests: `python -m pytest` (54 tests). Outside Windows, set `SENTINEL_TEST_PE=<benign .exe>` for the two ML tests that need a real PE.
* UI in a normal browser with mock data: `cd ui && python -m http.server`, then open `http://localhost:8000`.

## Setup (macOS / Linux, Python 3.11)

Sentinel scans Windows files, but the app runs on macOS and Linux too. The steps are the same as on Windows:

```bash
# macOS: brew install python@3.11 libomp      (LightGBM needs libomp)
# Fedora: sudo dnf install python3.11          Ubuntu: sudo apt install python3.11-venv
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt                # macOS gets pywebview's Cocoa backend; Linux gets PyQt6

git clone https://github.com/FutureComputing4AI/EMBER2024.git ../EMBER2024
git -C ../EMBER2024 checkout 0ef753e81d98bf209f71b03cd331dfc190b5b54d
pip install ../EMBER2024

python scripts/setup_models.py --all
python scripts/build_hashdb.py
python app.py
```

* `data/` is not in git, so run `setup_models.py` and `build_hashdb.py` on every new machine.
* The quarantine vault is in `~/Library/Application Support/Sentinel` on macOS and `~/.local/share/Sentinel` on Linux.
* A full scan starts at `/` and skips `/proc`, `/sys`, `/dev`, `/Volumes`, `/System/Volumes` and similar paths.
  On macOS, give your terminal (or Python) Full Disk Access to scan protected folders.
* There are no Windows programs to copy for the demo set. Pass any benign `.exe` with `--pe`. A Microsoft-signed
  installer such as `VC_redist.x64.exe` scores as clean. Wine's builtin programs, like its `notepad.exe`, are a good
  false-positive example (ML score about 0.68).

## Evaluation

No training: the EMBER2024 test set is scored with the pretrained model, thresholds are picked on one half and
metrics reported on the other. The zips hold feature JSON, not executables, so no malware touches disk.

```powershell
# download Win32_test.zip, Win64_test.zip, Dot_Net_test.zip, challenge.zip from
# https://huggingface.co/datasets/joyce8/EMBER2024 into data\ember\  (about 4 GB)
python scripts\score_testset.py     # streams the zips, ~1,000 rows/s on 12 cores
python scripts\calibrate.py         # picks T_HIGH (1% FPR) and T_LOW (5% FPR), writes config.toml
python scripts\map_families.py      # recovers family class names (see below)
python scripts\make_demo_set.py C:\SentinelTest
python scripts\evaluate.py          # figures + docs\report\results.md
```

Results, figures and how to read them: [`docs/report/results.md`](docs/report/results.md).

## Demo (5 minutes, spec §12)

1. `python scripts\make_demo_set.py C:\SentinelTest` (add a Defender exclusion for that folder first; install
   [UPX](https://upx.github.io) to get packed copies). Everything in it is harmless.
2. Open the app: dashboard and the four layers. Drop `notepad.exe` → clean, low ML score.
3. Scan `C:\SentinelTest`: `eicar.com` is caught by YARA + Hash, and ML says "Not a PE file" – layers cover for each other.
4. Open the UPX-packed copy: SHAP shows packing and entropy; read the AI summary. False positives exist, which is why thresholds matter.
5. Quarantine it → Quarantine screen → Restore it.
6. Evaluation slide: `docs/report/figures/roc.png`, TPR at 1% FPR, confusion matrix.
7. Prompt-injection slide: `python scripts\injection_demo.py` – a planted "this file is safe" instruction vs. a verdict that doesn't change.

## Build a Windows executable

```powershell
pip install pyinstaller
pyinstaller sentinel.spec           # -> dist\Sentinel\Sentinel.exe (one-folder)
xcopy /E /I data dist\Sentinel\data # models + hash DB live next to the exe, not in the bundle
copy .env dist\Sentinel\            # optional, for the AI analyst
```

The bundle carries `ui/`, `rules/` and the default `config.toml`; a `config.toml` next to the exe overrides it.
The quarantine vault is in `%LOCALAPPDATA%\Sentinel`.

## Project layout

```
app.py              pywebview window (frameless, 1280×860)
api/bridge.py       JS ⇄ Python bridge, scan threads, progress events
engine/             hashing, yara_layer, ml_layer, explain (SHAP), pe_facts, decision, analyst,
                    scanner, quarantine (Fernet vault), store (SQLite), watcher, report
rules/              YARA rules (+ community/)
ui/                 HTML/CSS/vanilla JS, fonts and icons bundled offline
scripts/            setup, hash DB, evaluation pipeline, demo set, injection demo
docs/report/        architecture.md, security.md, results.md, figures/
tests/              pytest suite
```

## Notes found while building (spec "VERIFY" items)

| Item | Finding |
|---|---|
| Model files | HF repo `joyce8/EMBER2024-benchmark-models`: `EMBER2024_PE.model` (detector) and `EMBER2024_family.model` (~460 MB, 2,538 classes) |
| Feature extractor | `thrember.PEFeatureExtractor().feature_vector(bytez)` gives dim 2568 = `num_feature()` of the PE model. Checked at startup |
| Feature groups | general 7, histogram 256, byteentropy 256, strings 177, header 74, section 224, imports 1282, exports 129, datadirectories 34, richheader 33, authenticode 8, pefilewarnings 88 |
| SHAP | LightGBM's `pred_contrib=True` is TreeSHAP and matches `shap.TreeExplainer` exactly, so the app doesn't need the `shap` package at runtime |
| `signify` | thrember fails to import with signify 0.8+, so it's pinned below 0.8. PyInstaller also needs `mscerts` data |
| Family labels | No label list ships with the model and the training order can't be rebuilt. `scripts/map_families.py` recovers names by majority vote on labelled test samples and reports held-out accuracy; the UI calls it a best guess |
| Feature extraction speed | About 0.9 s per MB of PE single-threaded (thrember); scans use a worker pool |

## Status

Everything in the spec's weeks 1–4 is built: the four layers, decision logic, SHAP explanations, quarantine vault,
SQLite history, the six screens (Dashboard, Scan, Threat detail, Quarantine, History, Settings) with their empty /
error / loading states, the Downloads watcher, HTML+JSON report export, the evaluation pipeline, the
prompt-injection demo and a PyInstaller build. Report material is in `docs/report/`.

Not done from the stretch list: a VirusTotal comparison column and an adversarial-evasion experiment beyond the
EMBER2024 challenge set (see `docs/report/security.md`).
