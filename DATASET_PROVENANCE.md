# Dataset Provenance & Feature Compatibility

## Training & Evaluation Data Source

All real ML models (`candidate_003` through `candidate_006`) were trained exclusively on **PCAP-derived flows** from the official **CSE-CIC-IDS2018** archive reconstructed under canonical L3 IP-layer total byte semantics (`l3_ip_total`).

- Raw datasets and PCAPs remain stored outside Git (`.gitignore` excludes `datasets/` and binary model artifacts).
- **Synthetic test fixtures** (`tests/helpers/synthetic_data.py`) are used strictly for unit/integration regression testing and demo walkthroughs—never as evidence of real-world intrusion detection efficacy.
- **UNSW-NB15** was not substituted for CSE-CIC-IDS2018 in canonical L3 model training.

## Selective CSE-CIC-IDS2018 Corpus (`cse2018_l3_v2`)

Prepared using `ReproducibleDatasetPreparer` (`Schema 2.0.0`, hash `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`, `l3_ip_total`, 28 features with genuine 60-second `src_unique_dst_ports_window`):

- **Raw PCAP-derived flows ingested:** `336,259` (`0` ingestion rejections)
- **`Infilteration` OOD records separated:** `21` -> saved in `unknown_ood.npz` (never coerced to `NORMAL`)
- **Deduplication & Embargo:** `38,393` contradictory duplicate rows + `221,818` exact duplicate feature vectors removed; `130` embargo boundary rows dropped (`within_file_class_chronological_with_embargo`), leaving `75,897` supervised rows across `train` (`53,129`), `val` (`11,385`), and `test` (`11,383`).

### Split Class Support (`cse2018_l3_v2`)

| Canonical Class | Train Support | Validation Support | Test Support | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `NORMAL` | 14,218 | 3,047 | 3,045 | Verified Benign traffic |
| `DOS_DDOS` | 24,827 | 5,320 | 5,320 | GoldenEye + Slowloris (single victim IP `172.31.69.25`) |
| `BOTNET` | 13,889 | 2,976 | 2,976 | Ares Botnet subset |
| `WEB_ATTACK` | 139 | 30 | 30 | Brute Force -Web (`172.31.69.28`) |
| `BRUTE_FORCE` | 56 | 12 | 12 | FTP-BruteForce (`172.31.69.25`) |
| `PORT_SCAN` | **0** | **0** | **0** | **Absent; explicitly NOT VERIFIED** |

## Independent Held-Out PCAP Scenarios

1. `Friday-02-03-2018_172.31.69.29.pcap` — **Held-out BOTNET host** (attacker `18.219.211.138` excluded from training splits).
2. `Friday-02-03-2018_172.31.69.26a.pcap` — **Normal pre-attack host** benign evaluation.
3. `Thursday-15-02-2018_UCAP172.31.69.25.pcap` — **DoS GoldenEye** (`18.219.211.138`) vs **DoS Slowloris** (`18.217.165.70`) vs `NORMAL`, evaluated separately.
4. `Thursday-22-02-2018_UCAP172.31.69.28.pcap` — **Web attack** (`18.218.115.60`) scenario.
5. `Thursday-01-03-2018_172.31.69.13_part2.pcap` — **Infiltration / OOD** (`13.58.225.34`) scenario.

## Documented Dataset Limitations

- **`CIC-IDS2017` unavailability:** Public `CIC-IDS2017` downloads remained unavailable in earlier acquisition checks; therefore `PORT_SCAN` has zero training/validation/test support and stays **`NOT VERIFIED`**.
- **Single-host Slowloris provenance:** All Slowloris PCAP flows originate from the same CSE-CIC-IDS2018 host pair; unseen-host Slowloris generalization remains **`NOT VERIFIED`**.
- **Pre-training L4 CSV deprecation:** Legacy CICFlowMeter CSVs used `l4_payload_only` byte counts and imputed/missing window features. Those CSVs are rejected when `strict_feature_parity=True` in favor of PCAP-reconstructed `l3_ip_total` flows.
