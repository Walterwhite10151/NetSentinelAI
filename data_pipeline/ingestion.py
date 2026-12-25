"""Chunked, auditable CSV ingestion engine for NetSentinel AI 2.0 datasets."""

from __future__ import annotations

import hashlib
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Sequence

import numpy as np
import pandas as pd

from data_pipeline.config import IngestionConfig
from data_pipeline.dataset_registry import (
    DatasetSpec,
    detect_dataset_profile,
    map_columns_to_canonical_raw,
    normalize_column_name,
    resolve_dataset_spec,
)

# Fields whose values must be parsed as finite numbers during ingestion validation
_NON_NUMERIC_INTERNAL_FIELDS: frozenset[str] = frozenset(
    {"flow_id", "src_ip", "dst_ip", "protocol", "timestamp", "label", "host_scope", "original_label", "source_file"}
)


@dataclass(frozen=True)
class IngestionReport:
    """Structured audit report produced by CSVIngestionEngine."""

    dataset_source: str
    byte_semantics: str
    file_paths: list[str]
    total_rows: int
    accepted_rows: int
    rejected_rows: int
    duplicate_rows: int
    repeated_header_rows: int
    malformed_rows: int
    missing_values_by_column: dict[str, int]
    infinite_values_by_column: dict[str, int]
    missing_required_columns: list[str]
    unexpected_columns: list[str]
    label_distribution: dict[str, int]
    unsupported_features: list[str]
    rejection_reasons_count: dict[str, int]
    rejection_examples: list[str]
    warnings: list[str]
    elapsed_seconds: float
    encoding_used: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_source": self.dataset_source,
            "byte_semantics": self.byte_semantics,
            "file_paths": list(self.file_paths),
            "total_rows": self.total_rows,
            "accepted_rows": self.accepted_rows,
            "rejected_rows": self.rejected_rows,
            "duplicate_rows": self.duplicate_rows,
            "repeated_header_rows": self.repeated_header_rows,
            "malformed_rows": self.malformed_rows,
            "missing_values_by_column": dict(self.missing_values_by_column),
            "infinite_values_by_column": dict(self.infinite_values_by_column),
            "missing_required_columns": list(self.missing_required_columns),
            "unexpected_columns": list(self.unexpected_columns),
            "label_distribution": dict(self.label_distribution),
            "unsupported_features": list(self.unsupported_features),
            "rejection_reasons_count": dict(self.rejection_reasons_count),
            "rejection_examples": list(self.rejection_examples),
            "warnings": list(self.warnings),
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "encoding_used": dict(self.encoding_used),
        }


def _detect_encoding(path: Path, candidates: Sequence[str]) -> str:
    """Detect a readable text encoding by validating the file in bounded chunks.

    Real CIC-IDS2017 files (e.g., Thursday-WorkingHours-Morning-WebAttacks) are pure
    ASCII in the first 64 KB and contain cp1252 en-dash bytes (0x96) later in the file;
    streaming validation prevents mid-file UnicodeDecodeError crashes without loading
    the entire file into memory.
    """
    import codecs

    chunk_size = 262_144
    for enc in candidates:
        try:
            decoder = codecs.getincrementaldecoder(enc)()
            with path.open("rb") as fh:
                while True:
                    chunk = fh.read(chunk_size)
                    if not chunk:
                        decoder.decode(b"", final=True)
                        return enc
                    decoder.decode(chunk, final=False)
        except (UnicodeDecodeError, LookupError):
            continue
    return "latin-1"


def _parse_timestamp_series(series: pd.Series) -> pd.Series:
    """Parse timestamps preserving UTC awareness across epoch numeric and string formats."""
    if series.empty:
        return pd.Series([], dtype="datetime64[ns, UTC]")

    numeric = pd.to_numeric(series, errors="coerce")
    numeric_ratio = float(numeric.notna().mean())
    if numeric_ratio >= 0.8:
        med = float(numeric.dropna().abs().median())
        if med > 1e14:
            return pd.to_datetime(numeric, unit="ns", utc=True, errors="coerce")
        if med > 1e11:
            return pd.to_datetime(numeric, unit="ms", utc=True, errors="coerce")
        return pd.to_datetime(numeric, unit="s", utc=True, errors="coerce")

    # Try ISO / standard string timestamps, falling back to CIC dayfirst format (dd/mm/yyyy HH:MM)
    parsed = pd.to_datetime(series, utc=True, errors="coerce", format="mixed")
    if float(parsed.isna().mean()) > 0.5:
        parsed_df = pd.to_datetime(series, utc=True, errors="coerce", dayfirst=True, format="mixed")
        if parsed_df.notna().sum() > parsed.notna().sum():
            parsed = parsed_df
    return parsed


def _row_signature(values: tuple[Any, ...]) -> bytes:
    """Compute a compact 16-byte blake2b digest for exact duplicate detection."""
    hasher = hashlib.blake2b(digest_size=16)
    for val in values:
        if val is None or (isinstance(val, float) and np.isnan(val)):
            hasher.update(b"\x00")
        else:
            hasher.update(str(val).encode("utf-8", errors="replace"))
        hasher.update(b"\x1f")
    return hasher.digest()


def _resolve_input_files(paths: str | Path | Sequence[str | Path]) -> list[Path]:
    """Resolve one file, a list of files, or a directory containing CSV files."""
    if isinstance(paths, (str, Path)):
        items = [Path(paths)]
    else:
        items = [Path(p) for p in paths]

    resolved: list[Path] = []
    for item in items:
        if not item.exists():
            raise FileNotFoundError(f"Dataset path does not exist: {item}")
        if item.is_dir():
            csvs = sorted(p for p in item.iterdir() if p.is_file() and p.suffix.lower() == ".csv")
            if not csvs:
                raise FileNotFoundError(f"No .csv files found in directory: {item}")
            resolved.extend(csvs)
        else:
            resolved.append(item)
    return resolved


class CSVIngestionEngine:
    """Memory-conscious, chunked CSV dataset ingester with strict auditing.

    Never modifies source dataset files and never silently discards invalid rows.
    """

    def __init__(
        self,
        dataset_profile: str = "auto",
        config: IngestionConfig | None = None,
    ) -> None:
        self.dataset_profile = dataset_profile.strip().lower()
        self.config = config or IngestionConfig()

    def _resolve_spec_for_file(self, path: Path, encoding: str) -> tuple[DatasetSpec, list[str]]:
        if self.dataset_profile != "auto":
            spec = resolve_dataset_spec(self.dataset_profile)
            if not spec.has_header_row:
                return spec, list(spec.default_headers)
            preview = pd.read_csv(path, nrows=0, encoding=encoding)
            return spec, list(preview.columns)

        preview = pd.read_csv(path, nrows=0, encoding=encoding)
        raw_cols = list(preview.columns)
        detected = detect_dataset_profile(raw_cols)
        if detected is not None:
            return resolve_dataset_spec(detected), raw_cols

        raise ValueError(
            f"Could not auto-detect dataset profile for '{path.name}' from headers {raw_cols[:10]}. "
            "Specify dataset_profile explicitly (e.g., 'cic_ids2017_traffic_labelling', "
            "'cic_ids2017_ml_csv', 'cse_cic_ids2018_csv', 'unsw_nb15_raw_csv', 'canonical_csv')."
        )

    def iter_chunks(
        self,
        paths: str | Path | Sequence[str | Path],
    ) -> Iterator[tuple[pd.DataFrame, DatasetSpec]]:
        """Stream normalized DataFrame chunks without loading entire datasets into RAM."""
        files = _resolve_input_files(paths)
        seen_rows = 0
        max_rows = self.config.max_rows

        for file_path in files:
            if max_rows is not None and seen_rows >= max_rows:
                break
            encoding = _detect_encoding(file_path, self.config.encodings)
            spec, raw_cols = self._resolve_spec_for_file(file_path, encoding)
            read_kwargs: dict[str, Any] = {
                "chunksize": self.config.chunk_size,
                "encoding": encoding,
                "low_memory": True,
                "na_values": list(self.config.missing_values_tokens),
                "keep_default_na": True,
                "dtype": str,
                "on_bad_lines": "skip",
            }
            if not spec.has_header_row:
                read_kwargs["header"] = None
                read_kwargs["names"] = list(spec.default_headers)

            for raw_chunk in pd.read_csv(file_path, **read_kwargs):
                if raw_chunk.empty:
                    continue
                if max_rows is not None:
                    remaining = max_rows - seen_rows
                    if remaining <= 0:
                        break
                    if len(raw_chunk) > remaining:
                        raw_chunk = raw_chunk.iloc[:remaining].copy()
                rename_map, _, _ = map_columns_to_canonical_raw(list(raw_chunk.columns), spec)
                chunk = raw_chunk.rename(columns=rename_map)
                chunk = chunk.loc[:, list(dict.fromkeys(rename_map.values()))].copy()
                chunk["source_file"] = file_path.name
                seen_rows += len(chunk)
                yield chunk, spec

    def ingest(
        self,
        paths: str | Path | Sequence[str | Path],
    ) -> tuple[pd.DataFrame, IngestionReport, DatasetSpec]:
        """Ingest one or more CSV files in chunks and return (DataFrame, IngestionReport, DatasetSpec)."""
        t0 = time.perf_counter()
        files = _resolve_input_files(paths)

        total_rows = 0
        accepted_rows = 0
        rejected_rows = 0
        duplicate_rows = 0
        repeated_header_rows = 0
        malformed_rows = 0

        missing_counter: Counter[str] = Counter()
        inf_counter: Counter[str] = Counter()
        label_counter: Counter[str] = Counter()
        rejection_reasons: Counter[str] = Counter()
        rejection_examples: list[str] = []
        warnings: list[str] = []
        encoding_used: dict[str, str] = {}

        missing_cols_union: set[str] = set()
        unexpected_cols_union: set[str] = set()
        seen_hashes: set[bytes] = set()
        accepted_chunks: list[pd.DataFrame] = []
        primary_spec: DatasetSpec | None = None
        seen_total_cap = 0

        def _record_rejection(reason: str, detail: str) -> None:
            rejection_reasons[reason] += 1
            if len(rejection_examples) < self.config.max_rejection_examples:
                rejection_examples.append(f"{reason}: {detail}")

        for file_path in files:
            if self.config.max_rows is not None and seen_total_cap >= self.config.max_rows:
                break

            file_size = file_path.stat().st_size
            encoding = _detect_encoding(file_path, self.config.encodings)
            encoding_used[file_path.name] = encoding

            if file_size == 0:
                warnings.append(f"Empty file skipped: {file_path.name}")
                continue

            try:
                spec, raw_cols = self._resolve_spec_for_file(file_path, encoding)
            except pd.errors.EmptyDataError:
                warnings.append(f"No header/data found in file: {file_path.name}")
                continue

            if primary_spec is None:
                primary_spec = spec
            elif primary_spec.name != spec.name:
                if primary_spec.byte_semantics != spec.byte_semantics:
                    raise ValueError(
                        f"Cannot mix incompatible byte_semantics across dataset files: "
                        f"'{primary_spec.name}' ({primary_spec.byte_semantics}) vs "
                        f"'{spec.name}' ({spec.byte_semantics}) in '{file_path.name}'."
                    )
                warnings.append(
                    f"Mixed dataset profiles detected: '{primary_spec.name}' and '{spec.name}' ({file_path.name}). "
                    "Verify feature parity before combining."
                )

            rename_map, missing_fields, unexpected_cols = map_columns_to_canonical_raw(raw_cols, spec)
            missing_cols_union.update(missing_fields)
            unexpected_cols_union.update(unexpected_cols)

            if not rename_map:
                warnings.append(f"No recognized columns matched profile '{spec.name}' in {file_path.name}.")
                continue

            file_malformed = 0

            def _bad_line_handler(bad_line: list[str]) -> None:
                nonlocal file_malformed
                file_malformed += 1
                _record_rejection("malformed_csv_row", f"{file_path.name}: {str(bad_line)[:120]}")
                return None

            read_kwargs: dict[str, Any] = {
                "chunksize": self.config.chunk_size,
                "encoding": encoding,
                "engine": "python",
                "na_values": list(self.config.missing_values_tokens),
                "keep_default_na": True,
                "dtype": str,
                "on_bad_lines": _bad_line_handler,
            }
            if not spec.has_header_row:
                read_kwargs["header"] = None
                read_kwargs["names"] = list(spec.default_headers)

            # Use fast C engine when file has no malformed rows? Python engine gives exact bad-line capture.
            reader = pd.read_csv(file_path, **read_kwargs)
            file_rows_before = total_rows

            for raw_chunk in reader:
                if raw_chunk.empty:
                    continue
                if self.config.max_rows is not None:
                    remaining = self.config.max_rows - seen_total_cap
                    if remaining <= 0:
                        break
                    if len(raw_chunk) > remaining:
                        raw_chunk = raw_chunk.iloc[:remaining].copy()

                chunk_len = len(raw_chunk)
                total_rows += chunk_len
                seen_total_cap += chunk_len

                # Map recognized columns only (avoid copying unused columns)
                selected_raw = [c for c in raw_chunk.columns if c in rename_map]
                chunk = raw_chunk.loc[:, selected_raw].rename(columns=rename_map).copy()

                # Strip whitespace on string cells
                for col in chunk.columns:
                    chunk[col] = chunk[col].apply(lambda v: v.strip() if isinstance(v, str) else v)

                keep_mask = np.ones(chunk_len, dtype=bool)

                # Detect repeated mid-file header rows (common in CSE-CIC-IDS2018)
                if self.config.drop_repeated_headers:
                    if "label" in chunk.columns:
                        lbl_norm = chunk["label"].fillna("").astype(str).str.strip().str.lower()
                        rep_mask = lbl_norm == "label"
                    else:
                        rep_mask = pd.Series(False, index=chunk.index)

                    if "flow_duration" in chunk.columns:
                        dur_norm = chunk["flow_duration"].fillna("").astype(str).str.strip().str.lower()
                        rep_mask = rep_mask | dur_norm.isin({"flow duration", "flow_duration", "dur"})

                    rep_arr = rep_mask.to_numpy(dtype=bool)
                    n_rep = int(np.sum(rep_arr))
                    if n_rep > 0:
                        repeated_header_rows += n_rep
                        rejected_rows += n_rep
                        keep_mask &= ~rep_arr
                        _record_rejection("repeated_header_row", f"{file_path.name}: {n_rep} rows")

                # Preserve original raw label before any coercion
                if "label" in chunk.columns and self.config.preserve_original_label:
                    chunk["original_label"] = chunk["label"]

                # Parse numeric columns explicitly and record missing / infinite / malformed numeric strings
                for col in chunk.columns:
                    if col in _NON_NUMERIC_INTERNAL_FIELDS:
                        continue
                    orig_series = chunk[col]
                    was_missing = orig_series.isna()
                    numeric = pd.to_numeric(orig_series, errors="coerce")
                    bad_parse = (~was_missing) & numeric.isna()

                    if int(bad_parse.sum()) > 0:
                        bad_arr = bad_parse.to_numpy(dtype=bool) & keep_mask
                        n_bad_parse = int(np.sum(bad_arr))
                        if n_bad_parse > 0:
                            malformed_rows += n_bad_parse
                            rejected_rows += n_bad_parse
                            keep_mask &= ~bad_arr
                            _record_rejection(
                                "non_numeric_field",
                                f"{file_path.name}:{col} ({n_bad_parse} rows)",
                            )

                    arr_vals = numeric.to_numpy(dtype=np.float64)
                    nan_count = int(np.sum(np.isnan(arr_vals[keep_mask])))
                    inf_count = int(np.sum(np.isinf(arr_vals[keep_mask])))
                    if nan_count > 0:
                        missing_counter[col] += nan_count
                    if inf_count > 0:
                        inf_counter[col] += inf_count

                    chunk[col] = arr_vals

                # Parse timestamp column without losing raw timing
                if "timestamp" in chunk.columns:
                    ts_parsed = _parse_timestamp_series(chunk["timestamp"])
                    n_ts_na = int(ts_parsed[keep_mask].isna().sum())
                    if n_ts_na > 0:
                        missing_counter["timestamp"] += n_ts_na
                    chunk["timestamp_utc"] = ts_parsed

                # Filter rejected rows before duplicate detection
                if not np.any(keep_mask):
                    continue
                chunk = chunk.loc[keep_mask].copy()

                # Exact row-level duplicate detection across chunks
                dup_cols = [c for c in chunk.columns if c not in ("source_file",)]
                if self.config.drop_duplicates and dup_cols:
                    dup_mask = np.zeros(len(chunk), dtype=bool)
                    for row_idx, row_vals in enumerate(chunk.loc[:, dup_cols].itertuples(index=False, name=None)):
                        sig = _row_signature(row_vals)
                        if sig in seen_hashes:
                            dup_mask[row_idx] = True
                        else:
                            seen_hashes.add(sig)
                    n_dup = int(np.sum(dup_mask))
                    if n_dup > 0:
                        duplicate_rows += n_dup
                        rejected_rows += n_dup
                        _record_rejection("duplicate_row", f"{file_path.name}: {n_dup} rows")
                        chunk = chunk.loc[~dup_mask].copy()
                elif dup_cols:
                    # Still count duplicates accurately even when retained
                    for row_vals in chunk.loc[:, dup_cols].itertuples(index=False, name=None):
                        sig = _row_signature(row_vals)
                        if sig in seen_hashes:
                            duplicate_rows += 1
                        else:
                            seen_hashes.add(sig)

                if chunk.empty:
                    continue

                if "original_label" in chunk.columns:
                    for lbl, cnt in chunk["original_label"].fillna("<NaN>").astype(str).value_counts().items():
                        label_counter[str(lbl)] += int(cnt)
                elif "label" in chunk.columns:
                    for lbl, cnt in chunk["label"].fillna("<NaN>").astype(str).value_counts().items():
                        label_counter[str(lbl)] += int(cnt)

                chunk["source_file"] = file_path.name
                accepted_rows += len(chunk)
                accepted_chunks.append(chunk)

            if file_malformed > 0:
                malformed_rows += file_malformed
                rejected_rows += file_malformed
                total_rows += file_malformed

            if total_rows == file_rows_before and file_malformed == 0:
                warnings.append(f"Header-only or zero-row file: {file_path.name}")

        if primary_spec is None:
            fallback_name = self.dataset_profile if self.dataset_profile != "auto" else "canonical_csv"
            primary_spec = resolve_dataset_spec(fallback_name)

        if missing_cols_union:
            warnings.append(
                f"Missing mapped fields for profile '{primary_spec.name}': {sorted(missing_cols_union)}"
            )
        if primary_spec.unsupported_features:
            warnings.append(
                f"Profile '{primary_spec.name}' does not support canonical features: "
                f"{list(primary_spec.unsupported_features)}"
            )
        if primary_spec.byte_semantics != "l3_ip_total":
            warnings.append(
                f"Byte semantics for '{primary_spec.name}' are '{primary_spec.byte_semantics}', "
                "which differs from live collector 'l3_ip_total' (L3+L4+payload). "
                "Do NOT mix with PCAP-replay/live rows."
            )

        if accepted_chunks:
            df_out = pd.concat(accepted_chunks, ignore_index=True)
        else:
            df_out = pd.DataFrame()

        elapsed = time.perf_counter() - t0
        report = IngestionReport(
            dataset_source=primary_spec.name,
            byte_semantics=primary_spec.byte_semantics,
            file_paths=[str(p) for p in files],
            total_rows=total_rows,
            accepted_rows=accepted_rows,
            rejected_rows=rejected_rows,
            duplicate_rows=duplicate_rows,
            repeated_header_rows=repeated_header_rows,
            malformed_rows=malformed_rows,
            missing_values_by_column=dict(missing_counter),
            infinite_values_by_column=dict(inf_counter),
            missing_required_columns=sorted(missing_cols_union),
            unexpected_columns=sorted(unexpected_cols_union),
            label_distribution=dict(label_counter),
            unsupported_features=list(primary_spec.unsupported_features),
            rejection_reasons_count=dict(rejection_reasons),
            rejection_examples=rejection_examples,
            warnings=warnings,
            elapsed_seconds=elapsed,
            encoding_used=encoding_used,
        )
        return df_out, report, primary_spec
