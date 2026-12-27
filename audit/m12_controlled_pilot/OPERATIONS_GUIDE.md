# NetSentinel AI 2.0 — Pilot Operations Guide (Windows-First)

This guide covers installing, validating, launching, operating, maintaining, and troubleshooting **NetSentinel AI 2.0** in a **controlled local pilot** environment using strictly **passive-only** network capture. No repository paths or user-specific directories are hardcoded.

---

## 1. Prerequisites & Installation

1. **Operating System:** Windows 11 (x64) recommended for pilot validation (Linux supported with `libpcap`/root or `CAP_NET_RAW`).
2. **Packet Capture Driver (Windows):** Install **Npcap** on Windows so passive sniffing via Scapy operates without packet injection.
3. **Python Environment:** Python `3.11+` (tested on `3.14.5`) inside a project virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   python -m pip check
   ```
4. **Model Bundles Directory (`NETSENTINEL_MODELS_ROOT`):**  
   Place validated `2.0.0` model bundle directories (e.g., `candidate_003_cse2018_l3`, `candidate_004_cse2018_l3_dos`, `candidate_005_cse2018_l3_cal`) under `models/v2/` or set:
   ```powershell
   $env:NETSENTINEL_MODELS_ROOT = "<PATH_TO_MODELS_V2>"
   ```

---

## 2. Startup Preflight & Interface Discovery

Run **preflight validation** before starting the UI to inspect Python dependencies, available network adapters, model bundle schema compatibility, database integrity, port availability, and Npcap capture permissions:

```powershell
.\.venv\Scripts\python.exe scripts/start_netsentinel.py `
  --mode live `
  --interface "Wi-Fi" `
  --models-root "<PATH_TO_MODELS_V2>" `
  --model-profile candidate_004_cse2018_l3_dos `
  --check-only `
  --probe-privileges
```

- **Fail-Closed Safety:** If `--mode live` encounters a missing interface, lacking capture permissions, an incompatible bundle, or a corrupt SQLite file, `start_netsentinel.py` aborts with exit code `1` and **never falls back silently to DEMO mode**.
- **Elevation Guidance:** Only run with Administrator/elevated capture privileges if `--probe-privileges` reports insufficient raw packet permission for your Npcap installation. Avoid routine Admin execution for offline tests or `--mode demo`.

---

## 3. Selecting a Model Profile

Pass `--model-profile` (or set `NETSENTINEL_MODEL_PROFILE`):

| Profile Argument | Behavior | When to Use |
| :--- | :--- | :--- |
| `candidate_004_cse2018_l3_dos` *(default)* | Higher DoS sensitivity (`attack=0.22`), uncalibrated `rf_binary` fallback noted in UI. | Controlled pilot testing prioritizing DoS detection recall. |
| `candidate_005_cse2018_l3_cal` | Validation-governed calibrated bundle (`attack=0.35`, all 4 supervised slots calibrated). | Controlled pilot where well-calibrated probability estimates and lower false-positive burden are prioritized. |
| `candidate_003_cse2018_l3` | Initial M6 CSE-2018 L3 bundle (`attack=0.30`, 4/4 supervised calibrated). | Reference/baseline comparison against Candidate 003. |
| `baseline-only` *(or `none`)* | Disables supervised ML intentionally; runs passive capture + per-device baseline only. | Environments without trained model bundles or clean baseline-only observation runs. |

---

## 4. Launching & Stopping NetSentinel AI

### Recommended Pilot Launch Command
```powershell
.\.venv\Scripts\python.exe scripts/start_netsentinel.py `
  --mode live `
  --interface "Wi-Fi" `
  --models-root "<PATH_TO_MODELS_V2>" `
  --model-profile candidate_005_cse2018_l3_cal `
  --baseline-db data/netsentinel_live_baseline.db `
  --incident-db data/netsentinel_live_incidents.db `
  --archive-dir data/incident_archives `
  --max-incidents 1000 `
  --port 8501
```

Optional flags:
- `--auto-capture`: Starts passive packet capture automatically upon dashboard startup.
- `--retention-days <N>`: Configures age-based archival target window (applied opt-in via UI or `manage_db.py`; never silently deletes without archive).
- `--mode demo`: Launches isolated synthetic demo dashboard (`DEMO` banner clearly rendered; strictly separate from `LIVE`).

### Graceful Shutdown
1. In the **Live Network Monitor** dashboard page, click **Stop Capture** and verify status transitions cleanly to `STOPPED`.
2. Press `Ctrl+C` in the terminal running `scripts/start_netsentinel.py`. The launcher terminates the Streamlit child process cleanly, flushes SQLite WAL handles, and joins worker threads cleanly (measured `~10 ms` pipeline shutdown).

---

## 5. Interpreting Dashboard Telemetry & Incidents

1. **Overview & Live Monitor:** Confirm the top banner reads `LIVE` (never `DEMO`), capture state shows `RUNNING`, and monitor `PACKETS DROPPED` / `Degraded Monitoring`. Any queue overflow or packet drop flags monitoring degradation loudly rather than hiding loss.
2. **Device Behaviour:**
   - **Device Identity Confidence:** `MAC-derived` (`mac:...`) and `Unverified / Interface` identities reflect lack of authenticated L2/L3 cryptographic binding. MAC addresses alone are never treated as verified ownership.
   - **Baseline Warm-Up:** Each newly observed scope requires **`200` confirmed `NORMAL` samples** (`WARMING_UP` -> `READY`). Malicious, anomalous, and uncertain flows are blocked from updating baselines to prevent baseline poisoning.
3. **Threat Detection:** Uses pagination (e.g., `10` alerts per page) to keep browser responsiveness fast while preserving full alert retention in memory.
4. **Incident History:**
   - Filter incidents using **Status**, **Severity**, **Verdict** (`MALICIOUS`, `UNCERTAIN_REVIEW`, `UNUSUAL_BEHAVIOUR`, `UNKNOWN_OOD`), **Origin** (`direct_ml`, `session_context_inherited`, `local_baseline_only`, `uncertain_missing_context`), **Affected Device**, or **Search ID / IP / Model / Class**.
   - Inspect each row's **Incident Investigation Summary** (`What happened`, `Device & Trust`, `Triggered Gates`, `Why Flagged`, `Top Contributing Features` via SHAP) and verify persistence/retention status in the **Incident Persistence & Retention Health** expander.
   - Remember: `UNCERTAIN_REVIEW` and `UNUSUAL_BEHAVIOUR` require human analyst review and must **not** be treated as confirmed attacks.

---

## 6. SQLite Lifecycle, Archival, Backup & Restore (`scripts/manage_db.py`)

Never manually delete `.db` files while NetSentinel is running. Use the safe offline CLI (`scripts/manage_db.py`), which enforces non-destructive defaults:

```powershell
# 1. Inspect incident & baseline DB sizes, row counts, WAL bytes, and index count
.\.venv\Scripts\python.exe scripts/manage_db.py status `
  --incident-db data/netsentinel_live_incidents.db `
  --baseline-db data/netsentinel_live_baseline.db

# 2. Run SQLite PRAGMA quick_check on both databases
.\.venv\Scripts\python.exe scripts/manage_db.py verify `
  --incident-db data/netsentinel_live_incidents.db `
  --baseline-db data/netsentinel_live_baseline.db

# 3. Create consistent online backups
.\.venv\Scripts\python.exe scripts/manage_db.py backup `
  --incident-db data/netsentinel_live_incidents.db `
  --baseline-db data/netsentinel_live_baseline.db `
  --dest-dir backups/

# 4. Opt-in archival by age (dry-run by default; add --apply to write JSONL archive and trim active table)
.\.venv\Scripts\python.exe scripts/manage_db.py archive `
  --incident-db data/netsentinel_live_incidents.db `
  --archive-dir data/incident_archives `
  --days 30
.\.venv\Scripts\python.exe scripts/manage_db.py archive `
  --incident-db data/netsentinel_live_incidents.db `
  --archive-dir data/incident_archives `
  --days 30 --apply

# 5. Atomic staging-verified restore (validates backup integrity before replacing target DB)
.\.venv\Scripts\python.exe scripts/manage_db.py restore `
  --backup-file backups/netsentinel_live_incidents.db.bak `
  --incident-db data/netsentinel_live_incidents.db
```

- When active incidents exceed `--max-incidents` (`1000` default), `SQLiteIncidentStore` appends evicted rows to `incidents_archive_YYYYMMDD.jsonl` under `--archive-dir` **before** deleting them from SQLite. If archival is disabled, silent unarchived deletion is refused unless explicitly overridden programmatically.

---

## 7. Troubleshooting Common Issues

| Symptom / Preflight Error | Cause | Corrective Action |
| :--- | :--- | :--- |
| `Requested interface '...' not found` | NIC name mismatch or disconnected adapter | Copy an exact name listed under `Available NICs:` in preflight output. |
| Capture privilege probe fails | Npcap missing, inactive, or insufficient permissions | Install/verify Npcap on Windows or run terminal with capture privileges. |
| `Bundle ... incompatible` | Schema mismatch, missing artifact, or corrupt `manifest.json` | Re-point `--models-root` to valid `2.0.0` `l3_ip_total` bundles or run `--model-profile baseline-only`. |
| `Port 8501 is already occupied` | Previous dashboard process or another local service holds port | Stop the existing instance or pass `--port 8502`. |
| `PRAGMA quick_check` fails on DB | Corrupt SQLite database from unclean external disk event | Run `manage_db.py restore` using your last known good `.bak` file, or point `--incident-db` to a clean path after preserving the corrupt file for forensics. |
| `Degraded Monitoring` banner appears | Traffic burst exceeded bounded queue capacity (`max_pending_batches=32`) | Inspect network burst source; reduce concurrent load on host; see [`RESOURCE_BUDGET.md`](RESOURCE_BUDGET.md). |
