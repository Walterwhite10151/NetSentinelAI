# NETSENTINEL AI 2.0 — WINDOWS-FIRST LOCAL DEPLOYMENT GUIDE

This guide covers installing, configuring, validating, running, and safely stopping NetSentinel AI 2.0 for **passive-only local network monitoring** on **Windows 11 / Windows 10**.

> **Passive-Only Guarantee:** NetSentinel AI 2.0 never sends active probes, port scans, ARP requests, or injected packets. All network monitoring uses passive packet sniffing via Npcap + Scapy.

---

## 1. Prerequisites & Privilege Model (Windows)

1. **Python Virtual Environment:** Python `3.11+` (validated in `.venv` on Python `3.14.5`).
2. **Npcap Driver (Required for LIVE packet capture on Windows):**
   - Install official Npcap with WinPcap API-compatible mode enabled if prompted.
   - Verify the Windows kernel driver is active:
     ```powershell
     sc.exe query npcap
     ```
     Confirm `STATE : 4  RUNNING`.
3. **Why Elevation May Be Required (and When It Is Not):**
   - **No Administrator privileges are needed** for `DEMO` mode, offline PCAP replay, unit/integration tests, or UI inspection.
   - **Administrator privileges (or Npcap configured for non-admin packet capture) are ONLY needed for raw packet capture in `LIVE` mode** if Npcap was installed with *"Restrict Npcap driver's access to Administrators only"*. When Npcap rejects unprivileged handles (`You don't have permission to perform this capture on that device`), NetSentinel AI surfaces the permission error cleanly in `LIVE` mode instead of silently falling back to `DEMO`.
   - Prefer running non-elevated whenever capturing is not needed, or grant non-admin capture access during Npcap installation rather than permanently elevating the entire Streamlit server.

---

## 2. Install Dependencies

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m pip check
```

Expected output for `pip check`: `No broken requirements found.`

---

## 3. Locate Model Bundles (Optional if Running Baseline-Only)

Place versioned trained bundles in a dedicated local directory outside Git (for example, `.\models\v2` or a separate local data drive):

- `candidate_003_cse2018_l3` (CSE-CIC-IDS2018 L3 default policy)
- `candidate_004_cse2018_l3_dos` (Improved DoS recall profile)
- `candidate_005_cse2018_l3_cal` (M10 calibrated + validation-governed threshold profile)

If no model bundles exist, NetSentinel AI safely falls back to **`baseline-only`** monitoring (no silent errors, no attack over-claiming).

---

## 4. Portable Preflight Validation (`--check-only`)

Before launching the dashboard in `LIVE` mode, run the portable startup checker (`scripts/start_netsentinel.py`) to verify dependencies, Npcap/Scapy interfaces, model bundle compatibility, and writable SQLite paths:

```powershell
.\.venv\Scripts\python.exe scripts\start_netsentinel.py `
  --check-only `
  --mode live `
  --interface "Wi-Fi" `
  --models-root ".\models\v2" `
  --model-profile "candidate_005_cse2018_l3_cal" `
  --baseline-db ".\data\netsentinel_baselines.db" `
  --incident-db ".\data\netsentinel_incidents.db"
```

Confirm exit code `0`, discovered NICs listed, selected interface present, and `Preflight validation PASSED.`

---

## 5. Configuration Options (CLI Flags & Environment Variables)

Every setting can be passed via `scripts/start_netsentinel.py` CLI flags or portable environment variables (zero hardcoded machine paths):

| CLI Flag | Environment Variable | Purpose | Example |
| --- | --- | --- | --- |
| `--mode` | `NETSENTINEL_MODE` | `demo` or `live` (never silently falls back) | `live` |
| `--interface` | `NETSENTINEL_INTERFACE` | Passive capture NIC name | `"Wi-Fi"` or `"Loopback Pseudo-Interface 1"` |
| `--auto-capture` | `NETSENTINEL_AUTO_CAPTURE` | Auto-start passive capture on LIVE startup (`1`/`0`) | `--auto-capture` |
| `--models-root` | `NETSENTINEL_MODELS_ROOT` | Directory containing candidate model bundles | `".\models\v2"` |
| `--model-profile` | `NETSENTINEL_MODEL_PROFILE` | Explicit profile: `auto`, `baseline-only`, `candidate_003_cse2018_l3`, `candidate_004_cse2018_l3_dos`, `candidate_005_cse2018_l3_cal` | `"candidate_005_cse2018_l3_cal"` |
| `--baseline-db` | `NETSENTINEL_BASELINE_DB` | SQLite path for per-device behavioral baselines | `".\data\netsentinel_baselines.db"` |
| `--incident-db` | `NETSENTINEL_INCIDENT_DB` | SQLite path for persistent alert/incident history | `".\data\netsentinel_incidents.db"` |
| `--port` | `STREAMLIT_SERVER_PORT` | Local Streamlit HTTP port (`127.0.0.1` loopback recommended) | `8501` |

---

## 6. Start NetSentinel AI Locally

### Option A — LIVE Passive Capture with Explicit Model Profile
```powershell
.\.venv\Scripts\python.exe scripts\start_netsentinel.py `
  --mode live `
  --interface "Wi-Fi" `
  --models-root ".\models\v2" `
  --model-profile "candidate_005_cse2018_l3_cal" `
  --baseline-db ".\data\netsentinel_baselines.db" `
  --incident-db ".\data\netsentinel_incidents.db" `
  --port 8501 `
  --auto-capture
```

### Option B — Baseline-Only Passive Capture (No ML Bundles Required)
```powershell
.\.venv\Scripts\python.exe scripts\start_netsentinel.py `
  --mode live `
  --interface "Wi-Fi" `
  --model-profile "baseline-only" `
  --port 8501
```

### Option C — Safe DEMO Mode (No Raw Capture Privileges Needed)
```powershell
.\.venv\Scripts\python.exe scripts\start_netsentinel.py --mode demo --port 8501
```

Open `http://127.0.0.1:8501` in a local browser.

---

## 7. Verify Live Status in Dashboard & Stop Safely

1. In the sidebar, confirm:
   - **Operating Mode** displays **`LIVE`** (or **`DEMO`**), never switching unexpectedly.
   - **Capture State** transitions `starting -> running` (or reports explicit `error` if permissions/NIC fail).
   - **Model Profile** shows the chosen bundle ID/version, schema `2.0.0`, calibration state, and decision thresholds on **Model Insights**.
   - **Live Network Monitor** increments captured/processed packet counters, emitted flows, queue high-water mark, and any `dropped` / `degraded_monitoring` warnings.
   - **Threat Detection** paginates alert cards (`Alerts per page` default `10`, options `[10, 25, 50, 100]`) so page switches remain responsive under high alert counts while retaining 100% of underlying alerts and incidents.
2. **Safe Shutdown:**
   - Click **Stop Capture** in the sidebar so `capture_state` transitions `stopping -> stopped`, flushing bounded queues before terminating Streamlit (`Ctrl+C` in the terminal).
   - Stopping via the UI or clean Streamlit shutdown calls `DashboardDataService.shutdown()` -> `NetSentinelPipeline.shutdown()`, which stops `NetworkCollector`, drains pending batches, and cleanly closes SQLite connections (`netsentinel_baselines.db` and `netsentinel_incidents.db`) with zero orphan worker threads.

---

## 8. Troubleshooting Common Windows Errors

- **`You don't have permission to perform this capture on that device`:** Npcap is restricting packet capture to Administrators. Re-run from an Administrator PowerShell prompt (only for `LIVE` capture) or reinstall Npcap without admin-only capture restriction.
- **`InterfaceNotFoundError`:** Run `--check-only` to print exact Windows NIC display names (e.g., `"Wi-Fi"`, `"Ethernet"`, `"Loopback Pseudo-Interface 1"`).
- **`unavailable-baseline-only` shown on Model Insights:** Check `--models-root` path and bundle manifest checksums/schema `2.0.0`.
- **Monitoring Degradation Warning:** Sustained high burst packet rates can saturate `max_pending_batches=32`. Lower capture volume, choose a less noisy NIC, or review **Live Network Monitor** drop counters rather than ignoring overload.
