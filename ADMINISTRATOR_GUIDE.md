# NetSentinel AI 2.0 Administrator Guide

## Deployment Topologies

| Aspect | Endpoint NIDS (`endpoint`) | Network Sensor NIDS (`network_sensor`) |
| :--- | :--- | :--- |
| **Intended Placement** | Individual Windows/Linux/macOS workstation or server | Dedicated host wired to switch SPAN/mirror port or network TAP |
| **Default Topology** | `local_nic` | `span_mirror` or `network_tap` |
| **Promiscuous Mode** | `False` (default) | `True` (default; overridable via `--no-promiscuous`) |
| **Traffic Visibility** | Traffic terminating at/originating from local host plus broadcasts | Mirrored L2/L3 frames forwarded by switch SPAN or inline TAP |
| **Known Limitation** | Standard Wi-Fi client NICs do **not** capture other stations' unicast LAN flows | Hardware switch SPAN required; local laptop NIC tests only validate interface/VLAN/promiscuous software paths |

## Configuration Reference (`configs/default_config.json`)

Runtime defaults live in `configs/default_config.json` and can be overridden cleanly via environment variables or CLI flags:

- `NETSENTINEL_MODE`: `LIVE` or `DEMO`
- `NETSENTINEL_INTERFACE`: Capture interface name (`Wi-Fi`, `eth0`, `en0`, etc.)
- `NETSENTINEL_DEPLOYMENT_MODE`: `endpoint` or `network_sensor`
- `NETSENTINEL_CAPTURE_TOPOLOGY`: `local_nic`, `span_mirror`, or `network_tap`
- `NETSENTINEL_PROMISCUOUS`: `1` or `0`
- `NETSENTINEL_MODELS_ROOT`: Path to candidate bundles directory
- `NETSENTINEL_MODEL_PROFILE`: `auto` (runs `ModelSelectionPolicy`), `baseline-only`, or candidate folder/path
- `NETSENTINEL_BASELINE_DB` / `NETSENTINEL_INCIDENT_DB`: SQLite DB file paths
- `NETSENTINEL_INCIDENT_ARCHIVE_DIR` / `NETSENTINEL_RETENTION_DAYS` / `NETSENTINEL_MAX_INCIDENTS`: Retention and overflow JSONL archival controls

## Model Governance & Verification

Candidate bundles must never be altered silently in production. Always verify bundle integrity before deployment:

```bash
python scripts/verify_bundles.py --models-root <PATH_TO_MODELS_V2> --deployment-mode endpoint
```

- Any file checksum tampering raises `ModelIntegrityError` and prevents bundle loading.
- Schema version mismatch, hash mismatch, or `l4_payload_only` byte semantics mismatch is blocked when `strict_feature_parity=True`.
- Unvalidated bundles (missing provenance or validation metrics) are never auto-promoted by `AdaptiveModelSelector`.

## SQLite Lifecycle & Recovery (`scripts/manage_db.py`)

```bash
# Inspect DB sizes, row counts, and WAL status
python scripts/manage_db.py status --incident-db data/netsentinel_live_incidents.db --baseline-db data/netsentinel_live_baseline.db

# Run PRAGMA quick_check integrity verification
python scripts/manage_db.py verify --incident-db data/netsentinel_live_incidents.db --baseline-db data/netsentinel_live_baseline.db

# Create consistent online SQLite backups
python scripts/manage_db.py backup --incident-db data/netsentinel_live_incidents.db --baseline-db data/netsentinel_live_baseline.db --dest-dir backups/

# Restore from a verified backup after corruption
python scripts/manage_db.py restore --backup-file backups/netsentinel_live_incidents.db.bak --incident-db data/netsentinel_live_incidents.db

# Dry-run archival preview (pass --apply to move aged rows into JSONL archive)
python scripts/manage_db.py archive --incident-db data/netsentinel_live_incidents.db --days 30
```

## Troubleshooting Common Failures

- **Port already in use (`Port 8501 occupied`):** Stop the conflicting process or pass `--port 8502`.
- **Missing raw capture permissions:** On Linux, apply `setcap cap_net_raw,cap_net_admin=eip` to `.venv/bin/python` or launch as root. On Windows, verify Npcap is installed and check `--probe-privileges`.
- **Queue overflow / `DEGRADED MONITORING`:** Pipeline bounded queues (`max_pending_batches=32`) reject new batches when inference lags behind burst traffic rather than exhausting RAM. Once backlog drains (`pending_batches == 0`), clear the warning via the sidebar **Acknowledge Degraded Warning** button.
- **Corrupted SQLite incident DB:** Capture continues operating safely in degraded memory mode (`persistence_degraded=True`). Restore via `scripts/manage_db.py restore`.
