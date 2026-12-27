# NetSentinel AI 2.0 — M13 Multi-Device Generalization & Isolation Report

**Branch:** `feature/martin-extended-pilot`  
**Verification Sources:** Genuine passive `Wi-Fi` SQLite baselines (`m12_pilot_baselines.db`, `m13_extended_wifi/extended_baseline.db`) + deterministic regression suite (`tests/test_m13_extended_pilot.py`).

---

## 1. Real Multi-Scope Passive Observations (`Wi-Fi` Interface)

Across live passive monitoring captures on the Windows `Wi-Fi` interface, `LocalBaselineTracker` automatically partitioned traffic into independent scopes without conflating MAC-derived observations with verified ownership:

| Observed Scope | Provenance (`identity_source`) | M12 Persistent DB (`m12_pilot_baselines.db`) | M13 `300s` Live DB (`extended_baseline.db`) | Physical Identity Claim |
| :--- | :--- | :--- | :--- | :--- |
| `Wi-Fi` *(midstream/stateless fallback)* | `unverified_midstream_fallback` / `unverified_stateless_fallback` | `249 / 200` (`READY`, persisted `12/25 -> 12/27`, `19` drift events) | `154 / 200` (`WARMING_UP`, restarted at `154`) | Interface fallback only (`Verified = False`) |
| `mac:a8:93:4a:0d:1a:9b` | `mac_derived` (`verified_syn` L3 direction) | `4 / 200` (`WARMING_UP`, reconnected across `16:12 -> 17:04`) | `2 / 200` (`WARMING_UP`, `13` alerts isolated under MAC) | L2 MAC observation only (`Verified = False`) |
| `mac:9e:86:49:a8:56:14` | `mac_derived` | `17 / 200` (`WARMING_UP`, `21` warmup rows stored) | Not active in 300s window | L2 MAC observation only (`Verified = False`) |

### Key Live Multi-Device Finding (Interface Fallback Contention)
- When incoming connections arrive midstream (missing initial TCP `SYN`, e.g., active browser/QUIC/CDN flows) or stateless UDP (`DNS:53`, `mDNS:5353`, `SSDP:1900`), the collector assigns the interface fallback scope (`Wi-Fi`) rather than guessing device ownership from MAC headers.
- Consequently, multi-endpoint traffic landing on `Wi-Fi` shares one aggregate fallback scope (`249/200` -> `READY`), creating natural variance (`z`-scores `3.5–6,082.5` in `m12_pilot_baselines.db`), whereas distinct SYN-initiated peer flows on `mac:a8:93:4a:0d:1a:9b` stay cleanly isolated in their own separate warming baseline (`2`–`4` flows).

---

## 2. Deterministic Verification Matrix (`tests/test_m13_extended_pilot.py`)

| Property Tested | Test Implementation | Verified Behavior |
| :--- | :--- | :--- |
| **Independent Scopes & Baseline Isolation** | `test_m13_multi_device_isolation_warmup_and_persistence` | `dev_alpha` (`22` NORMAL flows -> `READY`) and `dev_beta` (`5` NORMAL flows -> `WARMING_UP`) maintain isolated Welford feature statistics and categorical sets (`dst_ip`, `dst_port`, `protocol`). |
| **Anti-Poisoning Protection** | `test_m13_multi_device_isolation_warmup_and_persistence` | Submitting `MALICIOUS`, `UNCERTAIN_REVIEW`, and `UNKNOWN_OOD` flows (`50,000` bytes) via `update_batch_if_safe` leaves `dev_alpha` (`22`) and `dev_beta` (`5`) `observed_flows` untouched. |
| **Traffic Distribution Shift Detection** | `test_m13_multi_device_isolation_warmup_and_persistence` | Sending `120,000`-byte burst on `READY` `dev_alpha` triggers `is_anomalous_drift = True` strictly on `dev_alpha`, while `dev_beta` stays clean (`is_anomalous_drift = False`). |
| **Baseline Persistence Across Restart** | `test_m13_multi_device_isolation_warmup_and_persistence` & `300s` restart check | Closing `LocalBaselineTracker` and reopening SQLite restores exact `observed_flows` (`22`/`5` in test; `154`/`2` live) and passes `verify_integrity()`. |
| **Device Reconnection (DHCP Lease Change)** | `test_m13_device_reconnection_and_identity_instability` | Calling `rebind_device_ip("dev_alpha", new_src_ip="10.0.0.77", old_src_ip="10.0.0.10", src_mac=...)` maps new IP flows cleanly onto `dev_alpha` (`observed_flows == 6` retained without warm-up reset). |
| **Identity Instability & Conflict Guard** | `test_m13_device_reconnection_and_identity_instability` | Attempting non-reassigned claim of active IP `10.0.0.77` by `dev_rogue` (`allow_reassign=False`) returns `"ambiguous"` rather than overwriting ownership; transient `mac:de:ad:be:ef:00:99` resolves strictly to `tier == "MAC_DERIVED"` with `is_verified_device is False`. |

---

## 3. Practical Limitations Observed on Unmanaged Consumer Wi-Fi

1. **Midstream TCP & IPv6 SLAAC Privacy Churn:** Consumer OSes frequently rotate temporary IPv6 client addresses (multiple `2401:4900:...` addresses observed on the host within M12/M13 captures) and resume pre-existing HTTPS connections mid-session, keeping most flows in `unverified_midstream_fallback` (`Wi-Fi`) unless packets begin with a fresh TCP `SYN` or explicit `device_id` registry mapping is configured.
2. **Slow Warm-Up for Selective Peer MACs:** Over `300.01s`, peer MAC scope `mac:a8:93:4a:0d:1a:9b` accumulated only `2` confirmed `NORMAL` flows (while generating `13` alerts held in `WARMING_UP`), demonstrating that `200`-flow warm-up requires hours on low-volume isolated LAN peers rather than minutes.
