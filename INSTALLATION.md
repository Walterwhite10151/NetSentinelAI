# NetSentinel AI 2.0 Installation Guide

## System Requirements

- **Python:** 3.11 or newer (tested on Python 3.14 on Windows 11 and Ubuntu WSL2)
- **RAM:** Minimum 4 GB recommended (256 MB available free RAM floor enforced for ML loading; automatic safe fallback to `local-baseline-only` below threshold)
- **Operating Systems & Capture Prerequisites:**
  - **Windows 10 / 11:** Install [Npcap](https://npcap.com/) (`wpcap.dll` in `System32\Npcap` or `System32`) in WinPcap API-compatible mode for live capture.
  - **Linux:** Install `libpcap` (`sudo apt-get install libpcap-dev tcpdump`) and Python pip/venv dependencies. Run as root or grant non-root capture capabilities to the Python binary:
    ```bash
    sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
    ```
  - **macOS:** Ensure `libpcap` is present and install Wireshark `ChmodBPF` (or run with elevated privileges) so `/dev/bpf*` devices are readable.

## Automated Installation

### Windows (PowerShell)

```powershell
.\scripts\install.ps1
```

Optional flags:
- `-ModelsRoot <PATH_TO_MODELS_V2>` to verify candidate bundles during installation.
- `-SkipVenv` to use the active Python environment.
- `-SkipDbInit` to skip creating empty SQLite tables in `data/`.

### Linux / macOS (POSIX Shell)

```bash
chmod +x scripts/install.sh
./scripts/install.sh
```

Optional flags: `--models-root <PATH_TO_MODELS_V2>`, `--skip-venv`, `--skip-db-init`.

## Manual Installation

1. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows: .venv\Scripts\activate
   # Linux/macOS: source .venv/bin/activate
   ```
2. Install runtime dependencies and verify dependency consistency:
   ```bash
   pip install -r requirements.txt
   pip check
   ```
3. Initialize local SQLite baseline and incident databases:
   ```bash
   python scripts/init_db.py
   ```
4. Point NetSentinel AI to external versioned model bundles (kept outside Git):
   ```bash
   # Windows PowerShell:
   $env:NETSENTINEL_MODELS_ROOT = "<PATH_TO_MODELS_V2>"
   # Linux/macOS:
   export NETSENTINEL_MODELS_ROOT="<PATH_TO_MODELS_V2>"
   ```
5. Verify bundle integrity and deterministic selection policy:
   ```bash
   python scripts/verify_bundles.py --models-root "$NETSENTINEL_MODELS_ROOT"
   ```
6. Run startup preflight without launching the web UI:
   ```bash
   python scripts/start_netsentinel.py --mode live --check-only
   ```
   To run an offline workflow demonstration in an isolated temporary workspace without touching `data/`:
   ```bash
   python scripts/demo_release_workflow.py
   ```
