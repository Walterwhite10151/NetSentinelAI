# Release Checklist — NetSentinel AI 2.0.0

- [x] Dedicated development branch `feature/martin-v2-production-release` checked out from verified baseline; `main` untouched and unmerged.
- [x] Canonical `Schema 2.0.0` (`l3_ip_total`, 28 features, hash `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`) preserved across training, validation, bundles, and collector.
- [x] Existing validated candidates (`candidate_003`, `candidate_004`, `candidate_005`) and M1–M16 audit records preserved untouched.
- [x] Remediated `candidate_006_cse2018_l3_cal` trained strictly on `train.npz` + `val.npz` with shuffled CV=3 calibration across all 4 supervised slots; `test.npz` used strictly once post-freeze.
- [x] Round 1 engineering fixes implemented with regression tests (`tests/test_release_round1_engineering.py`).
- [x] Round 2 cross-platform, deployment mode, held-out `test.npz`, 5 PCAP scenarios, ambient M16 replay, and reliability/security checks executed and saved (`audit/release_validation/FINAL_VALIDATION_EVIDENCE.json`).
- [x] Round 3 packaging artifacts (`configs/default_config.json`, `scripts/install.ps1`, `scripts/install.sh`, `scripts/init_db.py`, `scripts/verify_bundles.py`, `scripts/demo_release_workflow.py`, `tests/test_release_packaging.py`) created and tested.
- [x] Live Streamlit UI verified in Chrome across `Overview`, `Live Network Monitor`, and `Model Insights`; test server stopped cleanly with zero orphaned processes.
- [x] All 11 release docs + 4 freeze deliverables authored (`README.md`, `ARCHITECTURE.md`, `INSTALLATION.md`, `USER_GUIDE.md`, `ADMINISTRATOR_GUIDE.md`, `SECURITY.md`, `MODEL_CARD.md`, `DATASET_PROVENANCE.md`, `TESTING_AND_VALIDATION.md`, `KNOWN_LIMITATIONS.md`, `RELEASE_NOTES.md`, `FINAL_PROJECT_COMPLETION_REPORT.md`, `FINAL_ACCEPTANCE_MATRIX.md`, `FINAL_ARCHITECTURE.md`, `RELEASE_CHECKLIST.md`).
- [x] Full `pytest` suite (`191 passed`), `pip check` (`No broken requirements found`), installer syntax checks (`install_ps1_errors=0`, `bash -n` exit `0`), and standalone imports verified.
- [x] Restricted release boundaries (`PORT_SCAN` = `NOT VERIFIED`, unseen-host `Slowloris` = `NOT VERIFIED`, physical `macOS` = `BLOCKED`, physical `SPAN` switch / full WSL2 Linux Scapy capture = `PARTIALLY VERIFIED` / `BLOCKED`) documented honestly without overclaiming.
- [x] Ready for Git commit & remote push to `feature/martin-v2-production-release` (`main` untouched).
