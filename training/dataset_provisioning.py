"""Dataset catalog, provisioning, checksum verification, and completeness inspection for M4."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from detection.schema import CANONICAL_BYTE_SEMANTICS

_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming hash buffer


@dataclass(frozen=True)
class ProvisioningDatasetSpec:
    """Authoritative provisioning specification for an official CIC dataset variant."""

    dataset_id: str
    display_name: str
    dataset_family: str
    role: str
    byte_semantics: str
    supports_canonical_l3: bool
    default_subdir: str
    expected_files: tuple[str, ...]
    official_urls: tuple[str, ...]
    download_instructions: str
    license_note: str
    min_required_disk_gb: float = 1.0
    min_recommended_ram_gb: float = 4.0
    file_aliases: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    notes: tuple[str, ...] = ()


PROVISIONING_CATALOG: dict[str, ProvisioningDatasetSpec] = {
    "cic_ids2017_pcap": ProvisioningDatasetSpec(
        dataset_id="cic_ids2017_pcap",
        display_name="CIC-IDS2017 Raw Network Captures (PCAPs)",
        dataset_family="CIC-IDS2017",
        role="primary_l3_training",
        byte_semantics=CANONICAL_BYTE_SEMANTICS,
        supports_canonical_l3=True,
        default_subdir="cic_ids2017/pcaps",
        expected_files=(
            "Monday-WorkingHours.pcap",
            "Tuesday-WorkingHours.pcap",
            "Wednesday-WorkingHours.pcap",
            "Thursday-WorkingHours.pcap",
            "Friday-WorkingHours.pcap",
        ),
        official_urls=(
            "https://www.unb.ca/cic/datasets/ids-2017.html",
        ),
        download_instructions=(
            "Download PCAPs from the official UNB CIC-IDS2017 page (PCAPs folder: Monday-Friday) and "
            "pair with TrafficLabelling CSVs for flow-level ground-truth labels. Place extracted .pcap files "
            "into datasets/cic_ids2017/pcaps/ (outside Git)."
        ),
        license_note="Academic/non-commercial research license with citation (Sharafaldin et al., ICISSP 2018).",
        min_required_disk_gb=55.0,
        min_recommended_ram_gb=16.0,
        file_aliases={
            "Wednesday-WorkingHours.pcap": ("Wednesday-workingHours.pcap",),
        },
        notes=(
            "Only source for CIC-IDS2017 that supports canonical live/training L3 byte semantics (l3_ip_total) via FlowAggregator.",
            "Pair with cic_ids2017_traffic_labelling CSVs to attach verified attack labels onto extracted L3 flows.",
        ),
    ),
    "cic_ids2017_traffic_labelling": ProvisioningDatasetSpec(
        dataset_id="cic_ids2017_traffic_labelling",
        display_name="CIC-IDS2017 GeneratedLabelledFlows / TrafficLabelling CSVs",
        dataset_family="CIC-IDS2017",
        role="ground_truth_and_l4_benchmark",
        byte_semantics="l4_payload_only",
        supports_canonical_l3=False,
        default_subdir="cic_ids2017/traffic_labelling_csv",
        expected_files=(
            "Monday-WorkingHours.pcap_ISCX.csv",
            "Tuesday-WorkingHours.pcap_ISCX.csv",
            "Wednesday-workingHours.pcap_ISCX.csv",
            "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
            "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
            "Friday-WorkingHours-Morning.pcap_ISCX.csv",
            "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
            "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        ),
        official_urls=(
            "https://www.unb.ca/cic/datasets/ids-2017.html",
        ),
        download_instructions=(
            "Download GeneratedLabelledFlows.zip from https://www.unb.ca/cic/datasets/ids-2017.html and "
            "extract all 8 TrafficLabelling CSVs into datasets/cic_ids2017/traffic_labelling_csv/."
        ),
        license_note="Academic/non-commercial research license with citation (Sharafaldin et al., ICISSP 2018).",
        min_required_disk_gb=1.5,
        min_recommended_ram_gb=8.0,
        notes=(
            "Byte features reflect L4 payload bytes only (l4_payload_only); cannot reconstruct canonical L3 IP-total bytes.",
            "Retains Source IP, Destination Port, and Timestamp, enabling both Feature 28 and 5-tuple ground-truth labeling of raw PCAPs.",
        ),
    ),
    "cic_ids2017_ml_csv": ProvisioningDatasetSpec(
        dataset_id="cic_ids2017_ml_csv",
        display_name="CIC-IDS2017 MachineLearningCSV (Anonymized)",
        dataset_family="CIC-IDS2017",
        role="l4_benchmark_only",
        byte_semantics="l4_payload_only",
        supports_canonical_l3=False,
        default_subdir="cic_ids2017/ml_csv",
        expected_files=(
            "Monday-WorkingHours.pcap_ISCX.csv",
            "Tuesday-WorkingHours.pcap_ISCX.csv",
            "Wednesday-workingHours.pcap_ISCX.csv",
            "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
            "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
            "Friday-WorkingHours-Morning.pcap_ISCX.csv",
            "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
            "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        ),
        official_urls=(
            "https://www.unb.ca/cic/datasets/ids-2017.html",
        ),
        download_instructions=(
            "Download MachineLearningCSV.zip from https://www.unb.ca/cic/datasets/ids-2017.html and extract into "
            "datasets/cic_ids2017/ml_csv/. Prefer cic_ids2017_pcap + cic_ids2017_traffic_labelling for L3 live parity."
        ),
        license_note="Academic/non-commercial research license with citation (Sharafaldin et al., ICISSP 2018).",
        min_required_disk_gb=1.0,
        min_recommended_ram_gb=8.0,
        notes=(
            "Lacks Source IP and Timestamp (src_unique_dst_ports_window unsupported) and uses l4_payload_only bytes.",
        ),
    ),
    "cse_cic_ids2018_pcap": ProvisioningDatasetSpec(
        dataset_id="cse_cic_ids2018_pcap",
        display_name="CSE-CIC-IDS2018 Original Network Traffic PCAPs",
        dataset_family="CSE-CIC-IDS2018",
        role="external_l3_validation",
        byte_semantics=CANONICAL_BYTE_SEMANTICS,
        supports_canonical_l3=True,
        default_subdir="cse_cic_ids2018/pcaps",
        expected_files=(),
        official_urls=(
            "https://www.unb.ca/cic/datasets/ids-2018.html",
            "https://registry.opendata.aws/cse-cic-ids2018/",
        ),
        download_instructions=(
            "Fetch daily PCAP archives via AWS Open Data CLI: "
            "aws s3 ls --no-sign-request --region ca-central-1 \"s3://cse-cic-ids2018/Original Network Traffic and Log data/\" "
            "and sync desired day captures into datasets/cse_cic_ids2018/pcaps/ (note: full archive spans hundreds of GB)."
        ),
        license_note="AWS Open Data Sponsorship Program / UNB CSE-CIC-IDS2018 license.",
        min_required_disk_gb=460.0,
        min_recommended_ram_gb=16.0,
        notes=(
            "Required if evaluating CSE-CIC-IDS2018 with canonical l3_ip_total live parity instead of L4 CSVs.",
        ),
    ),
    "cse_cic_ids2018_csv": ProvisioningDatasetSpec(
        dataset_id="cse_cic_ids2018_csv",
        display_name="CSE-CIC-IDS2018 Processed Traffic Data for ML Algorithms (10 CSVs)",
        dataset_family="CSE-CIC-IDS2018",
        role="external_l4_validation",
        byte_semantics="l4_payload_only",
        supports_canonical_l3=False,
        default_subdir="cse_cic_ids2018/ml_csv",
        expected_files=(
            "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv",
            "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",
            "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",
            "Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv",
            "Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv",
            "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",
            "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv",
            "Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv",
            "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv",
            "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv",
        ),
        official_urls=(
            "https://www.unb.ca/cic/datasets/ids-2018.html",
            "https://registry.opendata.aws/cse-cic-ids2018/",
        ),
        download_instructions=(
            "Download Processed CSVs via AWS Open Data CLI (approx 6.4 GB total): "
            "aws s3 cp --no-sign-request --region ca-central-1 "
            "\"s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/\" "
            "datasets/cse_cic_ids2018/ml_csv/ --recursive"
        ),
        license_note="AWS Open Data Sponsorship Program / UNB CSE-CIC-IDS2018 license.",
        min_required_disk_gb=7.0,
        min_recommended_ram_gb=16.0,
        file_aliases={
            "Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv": (
                "Tuesday-20-02-2018_TrafficForML_CICFlowMeter.csv",
            ),
        },
        notes=(
            "9 of 10 files omit Src IP / Dst IP (making Feature 28 unsupported without fabrication); Thuesday-20-02-2018 includes IPs.",
            "Uses l4_payload_only byte semantics and repeated mid-file header rows.",
        ),
    ),
}


@dataclass(frozen=True)
class DatasetProvisionStatus:
    """Completeness, checksum verification, and L3 suitability status for one dataset."""

    dataset_id: str
    display_name: str
    dataset_family: str
    dataset_dir: str
    status: str  # READY, INCOMPLETE, CHECKSUM_MISMATCH, MISSING
    byte_semantics: str
    supports_canonical_l3: bool
    expected_file_count: int
    present_files: list[str]
    missing_files: list[str]
    extra_files: list[str]
    total_bytes: int
    checksum_manifest_path: str | None
    checksum_verified: bool | None
    checksum_mismatches: list[str]
    missing_checksum_entries: list[str]
    official_urls: list[str]
    download_instructions: str
    blockers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_id": self.dataset_id,
            "display_name": self.display_name,
            "dataset_family": self.dataset_family,
            "dataset_dir": self.dataset_dir,
            "status": self.status,
            "byte_semantics": self.byte_semantics,
            "supports_canonical_l3": self.supports_canonical_l3,
            "expected_file_count": self.expected_file_count,
            "present_files": list(self.present_files),
            "missing_files": list(self.missing_files),
            "extra_files": list(self.extra_files),
            "total_bytes": int(self.total_bytes),
            "checksum_manifest_path": self.checksum_manifest_path,
            "checksum_verified": self.checksum_verified,
            "checksum_mismatches": list(self.checksum_mismatches),
            "missing_checksum_entries": list(self.missing_checksum_entries),
            "official_urls": list(self.official_urls),
            "download_instructions": self.download_instructions,
            "blockers": list(self.blockers),
        }


def validate_requested_dataset_id(dataset_id: str) -> ProvisioningDatasetSpec:
    """Resolve a CIC provisioning dataset_id and explicitly block UNSW-NB15 substitution."""
    key = str(dataset_id or "").strip().lower()
    if "unsw" in key:
        raise ValueError(
            "UNSW-NB15 cannot be silently substituted for CIC-IDS2017 or CSE-CIC-IDS2018. "
            "UNSW-NB15 lacks 11-12 of the 28 canonical features and does not match the 6-class taxonomy."
        )
    if key not in PROVISIONING_CATALOG:
        raise ValueError(
            f"Unknown dataset_id '{dataset_id}'. Available: {sorted(PROVISIONING_CATALOG.keys())}"
        )
    return PROVISIONING_CATALOG[key]


def compute_sha256(file_path: str | Path) -> str:
    """Compute SHA-256 hex digest using bounded streaming reads."""
    path = Path(file_path)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _data_files_in_dir(dataset_dir: Path) -> dict[str, Path]:
    """Return data files (excluding checksum/README metadata files) keyed by relative POSIX path."""
    ignored_names = {"sha256sums.json", "sha256sums", "sha256sums.txt", "provisioning_readme.md", ".gitkeep"}
    found: dict[str, Path] = {}
    if not dataset_dir.is_dir():
        return found
    for item in sorted(dataset_dir.rglob("*")):
        if not item.is_file():
            continue
        if item.name.lower() in ignored_names or item.suffix.lower() in {".sha256", ".md5"}:
            continue
        rel = item.relative_to(dataset_dir).as_posix()
        found[rel] = item
    return found


def write_checksum_manifest(
    dataset_dir: str | Path,
    *,
    dataset_id: str,
    manifest_name: str = "SHA256SUMS.json",
) -> Path:
    """Compute SHA-256 digests and sizes for all data files in dataset_dir and save manifest."""
    validate_requested_dataset_id(dataset_id)
    root = Path(dataset_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"Dataset directory does not exist: {root}")

    files_map = _data_files_in_dir(root)
    entries: dict[str, dict[str, Any]] = {}
    for rel_path, fpath in files_map.items():
        entries[rel_path] = {
            "sha256": compute_sha256(fpath),
            "size_bytes": int(fpath.stat().st_size),
        }

    payload = {
        "schema_version": "1.0.0",
        "dataset_id": dataset_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "file_count": len(entries),
        "files": entries,
    }
    out_path = root / manifest_name
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def _parse_checksum_manifest(manifest_path: Path) -> dict[str, tuple[str, int | None]]:
    """Parse SHA256SUMS.json or standard `<sha256>  <filename>` text files."""
    if manifest_path.suffix.lower() == ".json":
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = raw.get("files", {})
        if not isinstance(files, Mapping):
            raise ValueError(f"Malformed JSON checksum manifest: {manifest_path}")
        parsed: dict[str, tuple[str, int | None]] = {}
        for rel_name, info in files.items():
            if isinstance(info, Mapping):
                digest = str(info.get("sha256", "")).strip().lower()
                sz = info.get("size_bytes")
                parsed[str(rel_name)] = (digest, int(sz) if sz is not None else None)
            else:
                parsed[str(rel_name)] = (str(info).strip().lower(), None)
        return parsed

    parsed_txt: dict[str, tuple[str, int | None]] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        parts = clean.split(maxsplit=1)
        if len(parts) != 2:
            continue
        digest_hex = parts[0].strip().lower()
        fname = parts[1].lstrip("*").strip().replace("\\", "/")
        parsed_txt[fname] = (digest_hex, None)
    return parsed_txt


def verify_checksum_manifest(
    dataset_dir: str | Path,
    manifest_path: str | Path | None = None,
) -> tuple[bool, list[str], list[str], str | None]:
    """Verify SHA-256 checksums in dataset_dir against manifest if present."""
    root = Path(dataset_dir)
    target_manifest: Path | None = Path(manifest_path) if manifest_path else None
    if target_manifest is None:
        for candidate in ("SHA256SUMS.json", "SHA256SUMS", "SHA256SUMS.txt"):
            cand_path = root / candidate
            if cand_path.is_file():
                target_manifest = cand_path
                break
    if target_manifest is None or not target_manifest.is_file():
        return False, [], [], None

    expected = _parse_checksum_manifest(target_manifest)
    mismatches: list[str] = []
    missing_files: list[str] = []
    for rel_name, (expected_hex, expected_size) in expected.items():
        candidate = root / rel_name
        if not candidate.is_file():
            matches = [p for p in root.rglob(Path(rel_name).name) if p.is_file()]
            candidate = matches[0] if len(matches) == 1 else candidate
        if not candidate.is_file():
            missing_files.append(rel_name)
            continue
        if expected_size is not None and int(candidate.stat().st_size) != expected_size:
            mismatches.append(f"{rel_name}: size {candidate.stat().st_size} != expected {expected_size}")
            continue
        actual_hex = compute_sha256(candidate)
        if actual_hex != expected_hex:
            mismatches.append(f"{rel_name}: sha256 {actual_hex[:12]}... != expected {expected_hex[:12]}...")

    ok = len(mismatches) == 0 and len(missing_files) == 0 and len(expected) > 0
    return ok, mismatches, missing_files, str(target_manifest)


def inspect_dataset_provisioning(
    dataset_id: str,
    datasets_root: str | Path = "datasets",
    *,
    dataset_dir_override: str | Path | None = None,
    verify_checksums: bool = True,
    checksum_manifest: str | Path | None = None,
) -> DatasetProvisionStatus:
    """Inspect whether an official CIC dataset directory is present, complete, and intact."""
    spec = validate_requested_dataset_id(dataset_id)
    target_dir = Path(dataset_dir_override) if dataset_dir_override else (Path(datasets_root) / spec.default_subdir)
    files_map = _data_files_in_dir(target_dir)
    present_by_basename: dict[str, Path] = {}
    for rel, path in files_map.items():
        present_by_basename[path.name] = path

    matched_expected: list[str] = []
    missing_expected: list[str] = []
    consumed_basenames: set[str] = set()

    for expected_name in spec.expected_files:
        candidates = (expected_name,) + tuple(spec.file_aliases.get(expected_name, ()))
        matched = next((c for c in candidates if c in present_by_basename), None)
        if matched is not None:
            matched_expected.append(matched)
            consumed_basenames.add(matched)
        else:
            missing_expected.append(expected_name)

    all_present = sorted(files_map.keys())
    extra_files = [
        rel for rel, path in files_map.items() if path.name not in consumed_basenames
    ]
    total_bytes = sum(int(p.stat().st_size) for p in files_map.values())

    checksum_verified: bool | None = None
    checksum_mismatches: list[str] = []
    missing_checksum_entries: list[str] = []
    manifest_used: str | None = None

    if files_map and verify_checksums:
        ok, mismatches, missing_ck, found_manifest = verify_checksum_manifest(
            target_dir,
            manifest_path=checksum_manifest,
        )
        manifest_used = found_manifest
        if found_manifest is not None:
            checksum_verified = ok
            checksum_mismatches = mismatches
            missing_checksum_entries = missing_ck

    blockers: list[str] = []
    if not target_dir.exists() or not files_map:
        status = "MISSING"
        blockers.append(
            f"No files found in '{target_dir}'. Provision official files outside Git."
        )
    elif checksum_mismatches or missing_checksum_entries:
        status = "CHECKSUM_MISMATCH"
        if checksum_mismatches:
            blockers.append(f"SHA-256 verification failed for: {checksum_mismatches}")
        if missing_checksum_entries:
            blockers.append(f"Files listed in checksum manifest missing from disk: {missing_checksum_entries}")
    elif missing_expected:
        status = "INCOMPLETE"
        blockers.append(
            f"Missing {len(missing_expected)}/{len(spec.expected_files)} expected files: {missing_expected}"
        )
    else:
        if spec.expected_files:
            status = "READY"
        elif any(Path(f).suffix.lower() in {".pcap", ".pcapng", ".cap"} for f in all_present):
            status = "READY"
        else:
            status = "INCOMPLETE"
            blockers.append("No .pcap/.pcapng/.cap files found in PCAP dataset directory.")

    if not spec.supports_canonical_l3:
        blockers.append(
            f"{spec.dataset_id} uses byte_semantics='{spec.byte_semantics}', not canonical live 'l3_ip_total'."
        )

    return DatasetProvisionStatus(
        dataset_id=spec.dataset_id,
        display_name=spec.display_name,
        dataset_family=spec.dataset_family,
        dataset_dir=str(target_dir),
        status=status,
        byte_semantics=spec.byte_semantics,
        supports_canonical_l3=spec.supports_canonical_l3,
        expected_file_count=len(spec.expected_files),
        present_files=all_present,
        missing_files=missing_expected,
        extra_files=extra_files,
        total_bytes=total_bytes,
        checksum_manifest_path=manifest_used,
        checksum_verified=checksum_verified,
        checksum_mismatches=checksum_mismatches,
        missing_checksum_entries=missing_checksum_entries,
        official_urls=list(spec.official_urls),
        download_instructions=spec.download_instructions,
        blockers=blockers,
    )


def inspect_all_cic_datasets(
    datasets_root: str | Path = "datasets",
    *,
    verify_checksums: bool = True,
) -> dict[str, DatasetProvisionStatus]:
    """Return provisioning status across every official CIC dataset variant."""
    return {
        ds_id: inspect_dataset_provisioning(
            ds_id,
            datasets_root=datasets_root,
            verify_checksums=verify_checksums,
        )
        for ds_id in PROVISIONING_CATALOG
    }


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> list[Path]:
    """Extract a ZIP archive safely with zip-slip directory traversal prevention."""
    dest_resolved = dest_dir.resolve()
    extracted: list[Path] = []
    with zipfile.ZipFile(archive_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            member_name = Path(member.filename).name
            if not member_name:
                continue
            target_path = (dest_resolved / member.filename).resolve()
            if dest_resolved not in target_path.parents and target_path != dest_resolved:
                raise ValueError(f"Unsafe zip member path blocked: {member.filename!r}")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, target_path.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(target_path)
    return extracted


def provision_from_local_sources(
    source_paths: Sequence[str | Path],
    dataset_id: str,
    datasets_root: str | Path = "datasets",
    *,
    expected_archive_sha256: Mapping[str, str] | None = None,
    write_manifest: bool = True,
) -> DatasetProvisionStatus:
    """Copy or extract locally supplied CIC CSV/PCAP/ZIP files into datasets/ and verify integrity."""
    spec = validate_requested_dataset_id(dataset_id)
    target_dir = Path(datasets_root) / spec.default_subdir
    target_dir.mkdir(parents=True, exist_ok=True)

    for raw_src in source_paths:
        src = Path(raw_src)
        if not src.exists():
            raise FileNotFoundError(f"Supplied dataset source does not exist: {src}")
        if src.is_dir():
            for child in sorted(src.rglob("*")):
                if child.is_file() and child.suffix.lower() in {".csv", ".pcap", ".pcapng", ".cap"}:
                    shutil.copy2(child, target_dir / child.name)
            continue

        if expected_archive_sha256 and src.name in expected_archive_sha256:
            actual = compute_sha256(src)
            exp = expected_archive_sha256[src.name].strip().lower()
            if actual != exp:
                raise ValueError(
                    f"SHA-256 mismatch for '{src.name}': got {actual}, expected {exp}."
                )

        if src.suffix.lower() == ".zip":
            _safe_extract_zip(src, target_dir)
        else:
            shutil.copy2(src, target_dir / src.name)

    if write_manifest and _data_files_in_dir(target_dir):
        write_checksum_manifest(target_dir, dataset_id=spec.dataset_id)

    return inspect_dataset_provisioning(
        spec.dataset_id,
        datasets_root=datasets_root,
        verify_checksums=True,
    )


def init_provisioning_layout(datasets_root: str | Path = "datasets") -> Path:
    """Initialize gitignored datasets/ folder structure and local provisioning guide."""
    root = Path(datasets_root)
    root.mkdir(parents=True, exist_ok=True)
    lines = [
        "# NetSentinel AI 2.0 Local Dataset Directory (Ignored by Git)",
        "",
        "Raw CIC-IDS2017 / CSE-CIC-IDS2018 files must be stored here (outside Git).",
        "Do NOT substitute UNSW-NB15 for CIC datasets.",
        "",
        "## Expected Subdirectories & Official Sources",
        "",
    ]
    for spec in PROVISIONING_CATALOG.values():
        subdir = root / spec.default_subdir
        subdir.mkdir(parents=True, exist_ok=True)
        lines.append(f"### `{spec.dataset_id}` — {spec.display_name}")
        lines.append(f"- Directory: `{spec.default_subdir}/`")
        lines.append(f"- Byte Semantics: `{spec.byte_semantics}` (`supports_canonical_l3={spec.supports_canonical_l3}`)")
        lines.append(f"- Official URLs: {', '.join(spec.official_urls)}")
        lines.append(f"- Provisioning: {spec.download_instructions}")
        if spec.expected_files:
            lines.append(f"- Expected files ({len(spec.expected_files)}): {', '.join(spec.expected_files)}")
        lines.append("")

    readme_path = root / "PROVISIONING_README.md"
    readme_path.write_text("\n".join(lines), encoding="utf-8")
    return readme_path


@dataclass(frozen=True)
class StorageBudgetCheck:
    """Pre-flight disk and host memory verification before downloading CIC datasets."""

    dataset_id: str
    target_path: str
    free_disk_gb: float
    required_disk_gb: float
    disk_sufficient: bool
    ram_total_gb: float | None
    ram_available_gb: float | None
    recommended_ram_gb: float
    ram_sufficient: bool | None
    cpu_logical_count: int | None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_id": self.dataset_id,
            "target_path": self.target_path,
            "free_disk_gb": round(self.free_disk_gb, 2),
            "required_disk_gb": round(self.required_disk_gb, 2),
            "disk_sufficient": self.disk_sufficient,
            "ram_total_gb": round(self.ram_total_gb, 2) if self.ram_total_gb is not None else None,
            "ram_available_gb": round(self.ram_available_gb, 2) if self.ram_available_gb is not None else None,
            "recommended_ram_gb": round(self.recommended_ram_gb, 2),
            "ram_sufficient": self.ram_sufficient,
            "cpu_logical_count": self.cpu_logical_count,
            "warnings": list(self.warnings),
        }


def _host_memory_gb() -> tuple[float | None, float | None]:
    """Read host physical total & available RAM without requiring third-party packages."""
    try:
        if os.name == "nt":
            import ctypes

            buf = (ctypes.c_ulonglong * 8)()
            buf[0] = ctypes.sizeof(buf)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(buf):
                return buf[1] / (1024.0 ** 3), buf[2] / (1024.0 ** 3)
        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            vals: dict[str, float] = {}
            for line in meminfo.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].rstrip(":") in {"MemTotal", "MemAvailable"}:
                    vals[parts[0].rstrip(":")] = float(parts[1]) / (1024.0 ** 2)
            return vals.get("MemTotal"), vals.get("MemAvailable")
    except Exception:
        pass
    return None, None


def check_storage_and_memory_budget(
    dataset_id: str,
    datasets_root: str | Path = "datasets",
    *,
    required_disk_gb_override: float | None = None,
) -> StorageBudgetCheck:
    """Verify free disk space and RAM before attempting dataset acquisition."""
    spec = validate_requested_dataset_id(dataset_id)
    target_path = Path(datasets_root) / spec.default_subdir
    anchor = target_path
    while not anchor.exists() and anchor != anchor.parent:
        anchor = anchor.parent
    usage = shutil.disk_usage(anchor if anchor.exists() else Path("."))
    free_gb = usage.free / (1024.0 ** 3)
    req_gb = float(required_disk_gb_override) if required_disk_gb_override is not None else spec.min_required_disk_gb
    disk_ok = free_gb >= req_gb

    ram_tot, ram_avail = _host_memory_gb()
    ram_ok = (ram_tot >= spec.min_recommended_ram_gb) if ram_tot is not None else None
    warnings: list[str] = []
    if not disk_ok:
        warnings.append(
            f"Insufficient free disk space at '{target_path}' ({free_gb:.2f} GB free < {req_gb:.2f} GB required)."
        )
    if ram_ok is False:
        warnings.append(
            f"Host RAM ({ram_tot:.2f} GB total, {ram_avail:.2f} GB available) is below recommended "
            f"{spec.min_recommended_ram_gb:.2f} GB for full-scale {spec.dataset_id}; bounded/chunked sampling required."
        )

    return StorageBudgetCheck(
        dataset_id=spec.dataset_id,
        target_path=str(target_path),
        free_disk_gb=free_gb,
        required_disk_gb=req_gb,
        disk_sufficient=disk_ok,
        ram_total_gb=ram_tot,
        ram_available_gb=ram_avail,
        recommended_ram_gb=spec.min_recommended_ram_gb,
        ram_sufficient=ram_ok,
        cpu_logical_count=os.cpu_count(),
        warnings=warnings,
    )


def inspect_cse_cic_ids2018_s3_objects(
    prefix: str = "Processed Traffic Data for ML Algorithms/",
    *,
    max_keys: int = 50,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """Query the official public AWS S3 endpoint for CSE-CIC-IDS2018 key names and byte sizes."""
    url = (
        "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/?list-type=2"
        f"&max-keys={int(max_keys)}&prefix={urllib.parse.quote(prefix)}"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "NetSentinelAI/2.0"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        xml_bytes = resp.read()
    root = ET.fromstring(xml_bytes)
    ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
    objects: list[dict[str, Any]] = []
    total_bytes = 0
    for node in root.findall("s3:Contents", ns):
        key_el = node.find("s3:Key", ns)
        size_el = node.find("s3:Size", ns)
        if key_el is None or size_el is None or not key_el.text:
            continue
        sz = int(size_el.text or 0)
        total_bytes += sz
        objects.append({"key": key_el.text, "size_bytes": sz, "size_mb": round(sz / (1024.0 ** 2), 2)})
    return {
        "bucket": "s3://cse-cic-ids2018/",
        "region": "ca-central-1",
        "prefix": prefix,
        "object_count": len(objects),
        "total_bytes": total_bytes,
        "total_gb": round(total_bytes / (1024.0 ** 3), 2),
        "objects": objects,
    }


def probe_official_dataset_sources(timeout_sec: float = 12.0) -> dict[str, Any]:
    """Check HTTP reachability of official UNB CIC-IDS2017 and AWS CSE-CIC-IDS2018 endpoints."""
    endpoints = {
        "cic_ids2017_landing": "https://www.unb.ca/cic/datasets/ids-2017.html",
        "cic_ids2017_download_host": "http://cicresearch.ca/CICDataset/CIC-IDS-2017/",
        "cse_cic_ids2018_s3_root": "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/?list-type=2&delimiter=/&max-keys=10",
    }
    results: dict[str, dict[str, Any]] = {}
    for name, url in endpoints.items():
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NetSentinelAI/2.0"})
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                results[name] = {"url": url, "reachable": True, "http_status": int(resp.status)}
        except Exception as exc:
            results[name] = {
                "url": url,
                "reachable": False,
                "error_type": type(exc).__name__,
                "error": str(exc),
            }
    return results


def _s3_https_url(s3_key: str) -> str:
    return "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/" + urllib.parse.quote(s3_key)


def _fetch_http_range(url: str, start: int, end: int, *, timeout_sec: float = 30.0) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"Range": f"bytes={start}-{end}", "User-Agent": "NetSentinelAI/2.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        return resp.read()


def _parse_zip64_extra(extra: bytes, uncomp32: int, comp32: int, off32: int) -> tuple[int, int, int]:
    uncomp_sz = uncomp32
    comp_sz = comp32
    local_off = off32
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack("<HH", extra[pos : pos + 4])
        pos += 4
        if tag == 0x0001:
            block = extra[pos : pos + size]
            bpos = 0
            if uncomp32 == 0xFFFFFFFF and bpos + 8 <= len(block):
                uncomp_sz = struct.unpack("<Q", block[bpos : bpos + 8])[0]
                bpos += 8
            if comp32 == 0xFFFFFFFF and bpos + 8 <= len(block):
                comp_sz = struct.unpack("<Q", block[bpos : bpos + 8])[0]
                bpos += 8
            if off32 == 0xFFFFFFFF and bpos + 8 <= len(block):
                local_off = struct.unpack("<Q", block[bpos : bpos + 8])[0]
            break
        pos += size
    return uncomp_sz, comp_sz, local_off


def list_remote_s3_zip_members(
    s3_key: str,
    *,
    timeout_sec: float = 25.0,
) -> dict[str, dict[str, Any]]:
    """Read ZIP32/ZIP64 central directory of a remote S3 ZIP archive via bounded Range requests."""
    url = _s3_https_url(s3_key)
    with urllib.request.urlopen(
        urllib.request.Request(url, method="HEAD", headers={"User-Agent": "NetSentinelAI/2.0"}),
        timeout=timeout_sec,
    ) as resp:
        total_len = int(resp.headers["Content-Length"])

    tail_size = min(total_len, 262_144)
    tail = _fetch_http_range(url, total_len - tail_size, total_len - 1, timeout_sec=timeout_sec)

    loc64 = tail.rfind(b"PK\x06\x07")
    if loc64 >= 0 and loc64 + 16 <= len(tail):
        eocd64_off = struct.unpack("<Q", tail[loc64 + 8 : loc64 + 16])[0]
        rel64 = eocd64_off - (total_len - tail_size)
        if rel64 >= 0 and rel64 + 56 <= len(tail) and tail[rel64 : rel64 + 4] == b"PK\x06\x06":
            cd_size, cd_offset = struct.unpack("<QQ", tail[rel64 + 40 : rel64 + 56])
        else:
            raise ValueError(f"ZIP64 EOCD record out of tail range for {s3_key}")
    else:
        eocd = tail.rfind(b"PK\x05\x06")
        if eocd < 0:
            raise ValueError(f"End of central directory signature missing in {s3_key}")
        _, _, _, _, cd_size, cd_offset, _ = struct.unpack("<HHHHIIH", tail[eocd + 4 : eocd + 22])

    cd = _fetch_http_range(url, cd_offset, cd_offset + cd_size - 1, timeout_sec=timeout_sec)
    members: dict[str, dict[str, Any]] = {}
    pos = 0
    while pos + 46 <= len(cd):
        if cd[pos : pos + 4] != b"PK\x01\x02":
            break
        comp_method = struct.unpack("<H", cd[pos + 10 : pos + 12])[0]
        crc32_val = struct.unpack("<I", cd[pos + 16 : pos + 20])[0]
        comp32, uncomp32, fn_len, ex_len, cm_len = struct.unpack("<IIHHH", cd[pos + 20 : pos + 34])
        off32 = struct.unpack("<I", cd[pos + 42 : pos + 46])[0]
        fname = cd[pos + 46 : pos + 46 + fn_len].decode("utf-8", "replace")
        extra = cd[pos + 46 + fn_len : pos + 46 + fn_len + ex_len]
        uncomp_sz, comp_sz, local_off = _parse_zip64_extra(extra, uncomp32, comp32, off32)
        members[fname] = {
            "member_name": fname,
            "method": comp_method,
            "crc32": crc32_val,
            "compressed_bytes": comp_sz,
            "uncompressed_bytes": uncomp_sz,
            "local_header_offset": local_off,
        }
        pos += 46 + fn_len + ex_len + cm_len
    return members


def extract_remote_s3_zip_member(
    s3_key: str,
    member_name: str,
    dest_path: str | Path,
    *,
    member_meta: Mapping[str, Any] | None = None,
    chunk_bytes: int = 1024 * 1024,
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    """Stream-extract one member from an official S3 ZIP64 archive onto disk with CRC-32 + SHA-256 verification."""
    out_file = Path(dest_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    meta = dict(member_meta) if member_meta is not None else list_remote_s3_zip_members(s3_key)[member_name]
    uncomp_expected = int(meta["uncompressed_bytes"])
    comp_size = int(meta["compressed_bytes"])
    local_off = int(meta["local_header_offset"])
    method = int(meta["method"])
    expected_crc = int(meta["crc32"])

    if method not in (0, 8):
        raise ValueError(f"Unsupported ZIP compression method {method} for {member_name}")

    # Enforce storage budget before streaming
    usage = shutil.disk_usage(out_file.parent)
    needed = max(uncomp_expected + 64 * 1024 * 1024, comp_size)
    if usage.free < needed:
        raise RuntimeError(
            f"Insufficient free disk at '{out_file.parent}': "
            f"{usage.free / (1024**3):.2f} GB free < {needed / (1024**3):.2f} GB needed for {member_name}."
        )

    url = _s3_https_url(s3_key)
    lfh = _fetch_http_range(url, local_off, local_off + 29, timeout_sec=timeout_sec)
    if lfh[:4] != b"PK\x03\x04":
        raise ValueError(f"Bad local file header at offset {local_off} for {member_name}")
    fn_len, ex_len = struct.unpack("<HH", lfh[26:30])
    data_start = local_off + 30 + fn_len + ex_len
    data_end = data_start + comp_size - 1

    tmp_file = out_file.with_suffix(out_file.suffix + ".part")
    sha256_hash = hashlib.sha256()
    crc_running = 0
    written_bytes = 0
    decompressor = zlib.decompressobj(-zlib.MAX_WBITS) if method == 8 else None

    if comp_size == 0:
        out_file.write_bytes(b"")
    else:
        req = urllib.request.Request(
            url,
            headers={"Range": f"bytes={data_start}-{data_end}", "User-Agent": "NetSentinelAI/2.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp, tmp_file.open("wb") as fout:
            while True:
                buf = resp.read(chunk_bytes)
                if not buf:
                    break
                plain = decompressor.decompress(buf) if decompressor is not None else buf
                if plain:
                    fout.write(plain)
                    sha256_hash.update(plain)
                    crc_running = zlib.crc32(plain, crc_running)
                    written_bytes += len(plain)
            if decompressor is not None:
                tail_plain = decompressor.flush()
                if tail_plain:
                    fout.write(tail_plain)
                    sha256_hash.update(tail_plain)
                    crc_running = zlib.crc32(tail_plain, crc_running)
                    written_bytes += len(tail_plain)

        if (crc_running & 0xFFFFFFFF) != expected_crc:
            tmp_file.unlink(missing_ok=True)
            raise ValueError(
                f"CRC-32 mismatch extracting '{member_name}': got {crc_running & 0xFFFFFFFF:#x}, expected {expected_crc:#x}"
            )
        if uncomp_expected != 0xFFFFFFFF and written_bytes != uncomp_expected:
            tmp_file.unlink(missing_ok=True)
            raise ValueError(
                f"Extracted byte size mismatch for '{member_name}': got {written_bytes}, expected {uncomp_expected}"
            )
        tmp_file.replace(out_file)

    return {
        "source_url": url,
        "s3_key": s3_key,
        "member_name": member_name,
        "dest_path": str(out_file),
        "compressed_bytes": comp_size,
        "uncompressed_bytes": written_bytes,
        "crc32_hex": f"{expected_crc & 0xFFFFFFFF:08x}",
        "sha256": sha256_hash.hexdigest(),
    }


def download_official_s3_file(
    s3_key: str,
    dest_path: str | Path,
    *,
    chunk_bytes: int = 1024 * 1024,
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    """Stream-download a single file from s3://cse-cic-ids2018 onto disk with size & SHA-256 verification."""
    out_file = Path(dest_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    url = _s3_https_url(s3_key)
    with urllib.request.urlopen(
        urllib.request.Request(url, method="HEAD", headers={"User-Agent": "NetSentinelAI/2.0"}),
        timeout=timeout_sec,
    ) as resp:
        expected_size = int(resp.headers["Content-Length"])

    usage = shutil.disk_usage(out_file.parent)
    if usage.free < expected_size + 64 * 1024 * 1024:
        raise RuntimeError(
            f"Insufficient free disk at '{out_file.parent}': "
            f"{usage.free / (1024**3):.2f} GB free < {(expected_size / (1024**3)) + 0.06:.2f} GB."
        )

    tmp_file = out_file.with_suffix(out_file.suffix + ".part")
    sha256_hash = hashlib.sha256()
    written = 0
    req = urllib.request.Request(url, headers={"User-Agent": "NetSentinelAI/2.0"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp, tmp_file.open("wb") as fout:
        while True:
            buf = resp.read(chunk_bytes)
            if not buf:
                break
            fout.write(buf)
            sha256_hash.update(buf)
            written += len(buf)
    if written != expected_size:
        tmp_file.unlink(missing_ok=True)
        raise ValueError(f"Download truncated for {s3_key}: {written} != {expected_size}")
    tmp_file.replace(out_file)
    return {
        "source_url": url,
        "s3_key": s3_key,
        "dest_path": str(out_file),
        "size_bytes": written,
        "sha256": sha256_hash.hexdigest(),
    }
