# NetSentinel AI 2.0 Testing & Validation Summary

All final code tests and validations reported here executed against the current `feature/martin-v2-production-release` state.

## 1. Automated Unit & Integration Suite (`pytest`)

- **Command:** `.venv\Scripts\python.exe -m pytest -q`
- **Result:** **`191 passed, 1 warning in 234.93s`** (`0` failures, `0` skipped tests; single scikit-learn `IsolationForest max_samples` warning in an intentionally small 13-sample end-to-end test fixture).
- **New Release Test Suites Added:**
  - `tests/test_release_round1_engineering.py` (`5/5` passed): M16 uncalibrated RF guard, high-confidence OOD override + RSC `>1514B` packet tagging, ambiguous-parent teardown escalation guard, `AdaptiveModelSelector` deterministic provenance/L3/RAM-floor/manual-override tests, and cross-platform (`windows`, `linux`, `macos`) `check_capture_environment()` + collector RSC/topology metadata.
  - `tests/test_release_packaging.py` (`3/3` passed): `configs/default_config.json` contract check, `scripts/init_db.py`, `scripts/verify_bundles.py`, and isolated `scripts/demo_release_workflow.py` restart persistence.
- **Dashboard AppTest Suite:** `tests/test_dashboard.py` (`11/11` passed).

## 2. Live UI & Browser Verification

- **Live Streamlit Verification (`http://localhost:8512`):** Verified with headless/interactive Chromium browser inspection against `NETSENTINEL_MODELS_ROOT=<PATH_TO_MODELS_V2>` in `LIVE` mode.
  - Verified `Overview`, `Live Network Monitor` (both `Endpoint NIDS` and `Network Sensor` toggle), and `Model Insights` rendering with zero Streamlit tracebacks or UI exceptions.
  - Confirmed `Model Insights` displayed `Bundle Version: 2.0.0-cse2018-l3-cal-006`, all 4 estimators `Calibrated=true` (`isotonic`, `Fallback=false`), and the `AdaptiveModelSelector` audit table (`candidate_006_cse2018_l3_cal` #1, score `91.32`).

## 3. Dependency, CLI & Installer Verification

- **`pip check`:** `No broken requirements found.`
- **Standalone Imports:** Confirmed clean import across `agent`, `data_pipeline`, `detection`, `training`, `dashboard`, and CLI entrypoints (`start_netsentinel`, `init_db`, `verify_bundles`, `manage_db`, `demo_release_workflow`).
- **Installer Syntax Validation:**
  - `scripts/install.ps1`: PowerShell AST parser reported `install_ps1_errors=0`.
  - `scripts/install.sh`: `bash -n scripts/install.sh` exited cleanly inside Ubuntu WSL2 (`returncode=0`).
- **Startup Preflight & Workflow Checks:**
  - `scripts/start_netsentinel.py --check-only` passed in `DEMO` and `LIVE` modes across both `endpoint` (`local_nic`, `promiscuous=False`) and `network_sensor` (`span_mirror`, `promiscuous=True`).
  - `scripts/verify_bundles.py --models-root <PATH_TO_MODELS_V2>` verified SHA-256 checksums across all 4 bundles (`003`–`006`).
  - `scripts/demo_release_workflow.py` passed (`NORMAL`, `UNKNOWN_OOD` with `NIC_SEGMENT_COALESCING_DETECTED`, `UNCERTAIN_REVIEW`, SQLite restart retention).

## 4. Real-Data & Cross-Platform Validation Evidence

Full structured results live in `audit/release_validation/FINAL_VALIDATION_EVIDENCE.json` and `audit/release_validation/ROUND2_VALIDATION_REPORT.md`:

- **Windows 11 Live Endpoint Capture (`VERIFIED`):** `3,362` live Wi-Fi packets (`0` drops), `25` flows processed, `1` device tracked, `6` incidents persisted across SQLite restart.
- **Linux WSL2 (`PARTIALLY VERIFIED`):** Kernel `6.18.33.2-microsoft-standard-WSL2` real interface enumeration (`eth0`, `lo`), `CapEff=0000000000000000`, and unprivileged `AF_PACKET` `PermissionError` verified directly; full Linux Python/Scapy ML capture blocked by missing Linux `pip`/Python packages and non-interactive `sudo`.
- **macOS (`BLOCKED`):** No physical macOS hardware available; adapter interface/BPF checks verified via unit tests only.
- **Real Dataset & Held-Out PCAP Benchmarks (`candidate_003`–`006`):** Evaluated identically on untouched `test.npz` (`11,383` flows), `unknown_ood.npz` (`21` flows), `normal_preattack_26a` (`3,032`), `botnet_host_29` (`39,898`), `web_attack_28` (`3,556`), `infiltration_ood_13` (`50,518`), separated `dos_15_02` GoldenEye (`40,558`) + Slowloris (`14,580`) + Normal (`2,063`), and M16's `927`-flow ambient Wi-Fi stream.
- **Explicitly `NOT VERIFIED`:** `PORT_SCAN` detection (`0` dataset support) and unseen-host `Slowloris` generalization (single host pair in CSE-CIC-IDS2018).
