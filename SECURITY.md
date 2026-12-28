# NetSentinel AI 2.0 Security Architecture & Safeguards

## Passive-Only Design Guarantee

NetSentinel AI 2.0 is strictly a **passive network telemetry and intrusion detection system**:
- No packet injection, RST tearing, ARP spoofing, active port scanning, or ICMP/DNS probing.
- All detection decisions and UI actions (`LOG_ONLY`, `MONITOR`, `ANALYST_REVIEW`, `HIGH_PRIORITY_ALERT`) are **advisory only**; the system never modifies firewall rules or drops network traffic automatically.
- External network egress is not initiated by the detection pipeline or model evaluation runtime.

## Privilege Model

- Raw packet capture uses standard OS read-only capture interfaces (`Npcap` on Windows, `AF_PACKET`/`libpcap` on Linux, `BPF` on macOS).
- Offline analysis, bundle verification, database administration, and `DEMO` inspection require zero elevated privileges.
- Startup preflight (`scripts/start_netsentinel.py --probe-privileges`) reports privilege insufficiency transparently without crashing or falling back silently to `DEMO` mode.

## Identity & Spoofing Protections (SEC-04)

- **MAC observations are never treated as verified hardware ownership:** `mac_derived` and `mac_randomized_warning` remain distinct from `VERIFIED` identities (`configured_device_id`, `verified_dhcp_alias`).
- **`default_device_id` fallback cannot establish trusted identity ownership:** Ambiguous or midstream flows resolve to isolated fallback scopes (`interface_fallback_unverified`, `unidentified_device`) so untrusted peers cannot merge into another device's profile.
- **Ambiguous IP alias protection:** Conflicting IP-to-device bindings mark the scope `ambiguous_ip:<ip>` rather than overwriting an established device baseline.

## Baseline Poisoning Prevention

- Only flows classified as `NORMAL` that are not 1–2 packet teardown fragments and pass schema validation update `LocalBaselineTracker`.
- `MALICIOUS`, `UNCERTAIN_REVIEW`, `UNKNOWN_OOD`, and `UNUSUAL_BEHAVIOUR` flows are strictly excluded from online Welford baseline accumulators.

## Model Supply-Chain & Input Validation

- **Cryptographic Integrity:** `ModelManager.load_bundle()` verifies SHA-256 checksums for every `.joblib` estimator and metadata artifact recorded in `manifest.json` (`verify_checksums=True` default).
- **Schema & Parity Enforcement:** Bundles must match `SCHEMA_VERSION == "2.0.0"`, `CANONICAL_SCHEMA_HASH`, exact 28-feature ordering, and `byte_semantics == "l3_ip_total"` when `strict_feature_parity=True`.
- **Untrusted Numeric Guard:** Non-finite (`NaN`/`Inf`) and physically invalid inputs (e.g., negative durations or `src_unique_dst_ports_window < 1`) are rejected at feature validation before model inference.

## Operational Resilience

- **SQLite Corruption Containment:** `SQLiteIncidentStore` catches database initialization and write errors cleanly, closes failed connection handles immediately (preventing Windows file-lock leaks), surfaces `persistence_degraded=True`, and preserves existing files for explicit atomic `restore_database()` recovery.
- **Bounded Queue Telemetry:** Excess burst batches drop cleanly above `max_pending_batches` with exact telemetry counters and a mandatory degraded-monitoring alert—no silent data loss or unbounded RAM growth.
