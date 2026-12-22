"""Explicit, configurable label normalization into NetSentinel AI 2.0's 6-class taxonomy."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from data_pipeline._schema_bridge import AttackCategory, CANONICAL_CLASSES

UNKNOWN_LABEL = "UNKNOWN"
INVALID_LABEL = "INVALID"

_WHITESPACE_RE = re.compile(r"\s+")
_DASH_VARIANTS = ("\u2013", "\u2014", "\u2212", "\x96", "\x97", "\ufffd")


def normalize_raw_label_key(raw: Any) -> str:
    """Normalize case, whitespace, and dash/encoding artifacts for deterministic lookup."""
    if raw is None:
        return ""
    text = str(raw).replace("\ufeff", "")
    for ch in _DASH_VARIANTS:
        text = text.replace(ch, "-")
    text = _WHITESPACE_RE.sub(" ", text).strip().lower()
    # Collapse spaces around hyphens for consistent matching (e.g., 'web attack - xss')
    text = re.sub(r"\s*-\s*", " - ", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text


# Canonical 6-class self-mappings
_CANONICAL_SELF_MAP: dict[str, str] = {
    "normal": AttackCategory.NORMAL.value,
    "benign": AttackCategory.NORMAL.value,
    "dos_ddos": AttackCategory.DOS_DDOS.value,
    "port_scan": AttackCategory.PORT_SCAN.value,
    "brute_force": AttackCategory.BRUTE_FORCE.value,
    "botnet": AttackCategory.BOTNET.value,
    "web_attack": AttackCategory.WEB_ATTACK.value,
}

# Explicit CIC-IDS2017 & CSE-CIC-IDS2018 attack label mappings
_CIC_LABEL_MAP: dict[str, str] = {
    **_CANONICAL_SELF_MAP,
    # DOS / DDOS
    "dos hulk": AttackCategory.DOS_DDOS.value,
    "dos goldeneye": AttackCategory.DOS_DDOS.value,
    "dos slowloris": AttackCategory.DOS_DDOS.value,
    "dos slowhttptest": AttackCategory.DOS_DDOS.value,
    "dos attacks - hulk": AttackCategory.DOS_DDOS.value,
    "dos attacks - goldeneye": AttackCategory.DOS_DDOS.value,
    "dos attacks - slowloris": AttackCategory.DOS_DDOS.value,
    "dos attacks - slowhttptest": AttackCategory.DOS_DDOS.value,
    "ddos": AttackCategory.DOS_DDOS.value,
    "ddos attack - loic - udp": AttackCategory.DOS_DDOS.value,
    "ddos attack - hoic": AttackCategory.DOS_DDOS.value,
    "ddos attacks - loic - http": AttackCategory.DOS_DDOS.value,
    "ddos attacks - loic - udp": AttackCategory.DOS_DDOS.value,
    "ddos attacks - hoic": AttackCategory.DOS_DDOS.value,
    # PORT_SCAN
    "portscan": AttackCategory.PORT_SCAN.value,
    "port scan": AttackCategory.PORT_SCAN.value,
    # BRUTE_FORCE
    "ftp - patator": AttackCategory.BRUTE_FORCE.value,
    "ssh - patator": AttackCategory.BRUTE_FORCE.value,
    "ftp - bruteforce": AttackCategory.BRUTE_FORCE.value,
    "ssh - bruteforce": AttackCategory.BRUTE_FORCE.value,
    "ftp - brute force": AttackCategory.BRUTE_FORCE.value,
    "ssh - brute force": AttackCategory.BRUTE_FORCE.value,
    "brute force": AttackCategory.BRUTE_FORCE.value,
    # BOTNET
    "bot": AttackCategory.BOTNET.value,
    "botnet": AttackCategory.BOTNET.value,
    "botnet ares": AttackCategory.BOTNET.value,
    # WEB_ATTACK
    "web attack - brute force": AttackCategory.WEB_ATTACK.value,
    "web attack - xss": AttackCategory.WEB_ATTACK.value,
    "web attack - sql injection": AttackCategory.WEB_ATTACK.value,
    "web attack - sqli": AttackCategory.WEB_ATTACK.value,
    "brute force - web": AttackCategory.WEB_ATTACK.value,
    "brute force - xss": AttackCategory.WEB_ATTACK.value,
    "sql injection": AttackCategory.WEB_ATTACK.value,
    # Explicitly out-of-taxonomy attacks -> UNKNOWN (NEVER silently NORMAL!)
    "infiltration": UNKNOWN_LABEL,
    "infilteration": UNKNOWN_LABEL,  # known typo in CSE-CIC-IDS2018 CSVs
    "heartbleed": UNKNOWN_LABEL,
}

# Explicit UNSW-NB15 mappings (conservative: ambiguous families -> UNKNOWN!)
_UNSW_LABEL_MAP: dict[str, str] = {
    "normal": AttackCategory.NORMAL.value,
    "0": AttackCategory.NORMAL.value,
    "dos": AttackCategory.DOS_DDOS.value,
    "reconnaissance": AttackCategory.PORT_SCAN.value,
    # Out-of-taxonomy / ambiguous families in UNSW-NB15 -> UNKNOWN (NEVER NORMAL!)
    "fuzzers": UNKNOWN_LABEL,
    "analysis": UNKNOWN_LABEL,
    "backdoor": UNKNOWN_LABEL,
    "backdoors": UNKNOWN_LABEL,
    "exploits": UNKNOWN_LABEL,
    "generic": UNKNOWN_LABEL,
    "shellcode": UNKNOWN_LABEL,
    "worms": UNKNOWN_LABEL,
    "1": UNKNOWN_LABEL,  # binary attack flag without specific family
}

DEFAULT_LABEL_MAPS: dict[str, dict[str, str]] = {
    "canonical": _CANONICAL_SELF_MAP,
    "canonical_csv": _CANONICAL_SELF_MAP,
    "pcap_replay": _CIC_LABEL_MAP,
    "cic_ids2017_traffic_labelling": _CIC_LABEL_MAP,
    "cic_ids2017_ml_csv": _CIC_LABEL_MAP,
    "cse_cic_ids2018_csv": _CIC_LABEL_MAP,
    "unsw_nb15_raw_csv": _UNSW_LABEL_MAP,
    "unsw_nb15_split_csv": _UNSW_LABEL_MAP,
    "auto": {**_UNSW_LABEL_MAP, **_CIC_LABEL_MAP},
}

_INVALID_TOKENS: frozenset[str] = frozenset({"", "nan", "none", "null", "n/a", "na", "label"})


@dataclass(frozen=True)
class LabelDistributionReport:
    """Structured report of raw-to-canonical label normalization."""

    dataset_profile: str
    total_records: int
    canonical_counts: dict[str, int]
    unknown_count: int
    invalid_count: int
    rejected_count: int
    raw_to_normalized: dict[str, str]
    unmapped_raw_labels: dict[str, int]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_profile": self.dataset_profile,
            "total_records": self.total_records,
            "canonical_counts": dict(self.canonical_counts),
            "unknown_count": self.unknown_count,
            "invalid_count": self.invalid_count,
            "rejected_count": self.rejected_count,
            "raw_to_normalized": dict(self.raw_to_normalized),
            "unmapped_raw_labels": dict(self.unmapped_raw_labels),
            "warnings": list(self.warnings),
        }


class LabelNormalizer:
    """Deterministic label normalizer preserving original labels and never silently mapping unknown -> NORMAL."""

    def __init__(
        self,
        dataset_profile: str = "auto",
        custom_mappings: Mapping[str, str] | None = None,
        unknown_label_policy: str = "mark_unknown",
    ) -> None:
        if unknown_label_policy not in ("mark_unknown", "reject"):
            raise ValueError(
                f"unknown_label_policy must be 'mark_unknown' or 'reject', got {unknown_label_policy!r}"
            )
        profile_key = dataset_profile.strip().lower()
        if profile_key not in DEFAULT_LABEL_MAPS:
            raise ValueError(
                f"Unknown label mapping profile '{dataset_profile}'. "
                f"Available: {sorted(DEFAULT_LABEL_MAPS.keys())}"
            )

        self.dataset_profile = profile_key
        self.unknown_label_policy = unknown_label_policy

        valid_targets = set(CANONICAL_CLASSES) | {UNKNOWN_LABEL, INVALID_LABEL}
        merged: dict[str, str] = {}
        for k, v in DEFAULT_LABEL_MAPS[profile_key].items():
            merged[normalize_raw_label_key(k)] = v

        if custom_mappings:
            for k, v in custom_mappings.items():
                norm_target = str(v).strip().upper()
                if norm_target not in valid_targets:
                    raise ValueError(
                        f"Invalid target label '{v}' for '{k}'. Must be one of {sorted(valid_targets)}."
                    )
                merged[normalize_raw_label_key(k)] = norm_target

        self._mapping = merged

    @property
    def mapping(self) -> dict[str, str]:
        """Return a copy of the normalized lookup table."""
        return dict(self._mapping)

    @classmethod
    def from_json(cls, path: str | Path) -> "LabelNormalizer":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            dataset_profile=data.get("dataset_profile", "auto"),
            custom_mappings=data.get("custom_mappings"),
            unknown_label_policy=data.get("unknown_label_policy", "mark_unknown"),
        )

    def normalize_one(self, raw_label: Any) -> tuple[str, str]:
        """Normalize a single raw label.

        Returns:
            (normalized_label, status) where status is one of:
            - "mapped": matched a canonical 6-class label
            - "known_out_of_taxonomy": explicitly recognized as outside the 6-class taxonomy (UNKNOWN)
            - "unmapped_unknown": unrecognized string (UNKNOWN; never mapped to NORMAL)
            - "invalid": empty, NaN, null, or repeated header token (INVALID)
        """
        key = normalize_raw_label_key(raw_label)
        # Guard against numeric float NaN passed directly
        if isinstance(raw_label, float) and raw_label != raw_label:
            return INVALID_LABEL, "invalid"
        if key in _INVALID_TOKENS:
            return INVALID_LABEL, "invalid"

        # Handle CIC-IDS2017 corrupted replacement char / missing dash on web attacks
        if key in self._mapping:
            target = self._mapping[key]
            if target == UNKNOWN_LABEL:
                return UNKNOWN_LABEL, "known_out_of_taxonomy"
            if target == INVALID_LABEL:
                return INVALID_LABEL, "invalid"
            return target, "mapped"

        # Fuzzy-free safe check for CIC Web Attack encoding variants where non-ASCII dash became spaces
        if key.startswith("web attack "):
            compact = key.replace(" - ", " ").replace("  ", " ")
            if "brute force" in compact:
                return AttackCategory.WEB_ATTACK.value, "mapped"
            if "xss" in compact:
                return AttackCategory.WEB_ATTACK.value, "mapped"
            if "sql injection" in compact or "sqli" in compact:
                return AttackCategory.WEB_ATTACK.value, "mapped"

        return UNKNOWN_LABEL, "unmapped_unknown"

    def normalize_sequence(
        self,
        raw_labels: Sequence[Any],
    ) -> tuple[list[str], list[bool], LabelDistributionReport]:
        """Normalize a sequence of raw labels and return keep flags & distribution report.

        Never silently maps unknown or invalid labels to ``NORMAL``.
        """
        normalized: list[str] = []
        keep_mask: list[bool] = []
        canon_counter: Counter[str] = Counter({c: 0 for c in CANONICAL_CLASSES})
        unmapped_counter: Counter[str] = Counter()
        raw_to_norm: dict[str, str] = {}
        unknown_count = 0
        invalid_count = 0
        rejected_count = 0

        for raw in raw_labels:
            raw_str = "<NaN>" if (isinstance(raw, float) and raw != raw) else ("" if raw is None else str(raw))
            target, status = self.normalize_one(raw)
            normalized.append(target)
            raw_to_norm[raw_str] = target

            if status == "mapped":
                canon_counter[target] += 1
                keep_mask.append(True)
            elif status == "invalid":
                invalid_count += 1
                keep_mask.append(False)
                rejected_count += 1
            else:
                unknown_count += 1
                unmapped_counter[raw_str] += 1
                if self.unknown_label_policy == "reject":
                    keep_mask.append(False)
                    rejected_count += 1
                else:
                    keep_mask.append(True)

        warnings: list[str] = []
        missing_classes = [c for c in CANONICAL_CLASSES if canon_counter[c] == 0]
        if missing_classes:
            warnings.append(f"Canonical classes absent from input: {missing_classes}")
        if unknown_count > 0:
            warnings.append(
                f"{unknown_count} records mapped to {UNKNOWN_LABEL} (policy={self.unknown_label_policy}); "
                "none were coerced to NORMAL."
            )
        if invalid_count > 0:
            warnings.append(f"{invalid_count} invalid/empty label records rejected.")

        report = LabelDistributionReport(
            dataset_profile=self.dataset_profile,
            total_records=len(raw_labels),
            canonical_counts=dict(canon_counter),
            unknown_count=unknown_count,
            invalid_count=invalid_count,
            rejected_count=rejected_count,
            raw_to_normalized=raw_to_norm,
            unmapped_raw_labels=dict(unmapped_counter),
            warnings=warnings,
        )
        return normalized, keep_mask, report
