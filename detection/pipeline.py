"""End-to-end passive detection pipeline orchestrating capture, baseline, ML/OOD, alerts & dashboard contracts."""

from __future__ import annotations

import hashlib
import logging
import queue
import threading
import time
from collections import OrderedDict, deque
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Sequence

from detection.alert_store import SQLiteIncidentStore
from detection.contracts import (
    BaselineAssessment,
    BatchDetectionReport,
    CollectorProtocol,
    DashboardConsumerProtocol,
    DashboardSnapshot,
    DecisionBreakdown,
    DetectionResult,
    DeviceProfileSummary,
    FlowMetadata,
    IncidentHistoryRecord,
    ModelOutputsSummary,
    ModelPredictionEvidence,
    NetworkActivityEvent,
    PreprocessorProtocol,
    ProcessedFlowBatch,
    RawNetworkFlow,
    StructuredThreatAlert,
    utc_now,
)
from detection.detection_engine import DetectionEngine
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import (
    KNOWN_DATASET_LIMITATIONS,
    ModelIntegrityError,
    ModelManager,
)
from detection.model_selection import (
    AdaptiveModelSelector,
    DeploymentMode,
    ModelSelectionDecision,
    ModelSelectionPolicy,
    inspect_host_environment,
)
from detection.schema import (
    CANONICAL_BYTE_SEMANTICS,
    CANONICAL_SCHEMA_HASH,
    FeatureCompatibilityError,
    RecommendedAction,
    SCHEMA_VERSION,
    SchemaValidationError,
    Severity,
    Verdict,
    verify_feature_definition_compatibility,
    verify_schema_compatibility,
)

logger = logging.getLogger(__name__)


class CaptureState(str, Enum):
    """Explicit lifecycle states for passive live network capture."""

    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    ERROR = "error"


@dataclass(frozen=True)
class PipelineBatchOutput:
    """Output returned for a processed batch of raw network flows."""

    report: BatchDetectionReport | None
    activity_events: list[NetworkActivityEvent] = field(default_factory=list)
    new_alerts: list[StructuredThreatAlert] = field(default_factory=list)
    updated_incidents: list[IncidentHistoryRecord] = field(default_factory=list)
    snapshot: DashboardSnapshot | None = None
    ml_available: bool = True
    warnings: list[str] = field(default_factory=list)


class AlertDeduplicator:
    """Bounded time-window deduplicator with optional corruption-tolerant SQLite persistence."""

    def __init__(
        self,
        dedup_window_seconds: float = 120.0,
        max_incidents: int = 1000,
        incident_db_path: str | Path | None = None,
        incident_archive_dir: str | Path | None = None,
        incident_retention_days: float | None = None,
        auto_archive_on_overflow: bool = True,
    ) -> None:
        if dedup_window_seconds < 0.0:
            raise ValueError("dedup_window_seconds must be >= 0.0.")
        if max_incidents < 1:
            raise ValueError("max_incidents must be >= 1.")
        self.dedup_window_seconds = float(dedup_window_seconds)
        self.max_incidents = int(max_incidents)
        self._lock = threading.Lock()
        self._incidents: OrderedDict[str, IncidentHistoryRecord] = OrderedDict()
        self._seq: int = 0
        self._deduplicated_count: int = 0
        self._fallback_persistence_errors: int = 0
        self._last_fallback_persistence_error: str | None = None
        self._store: SQLiteIncidentStore | None = (
            SQLiteIncidentStore(
                db_path=incident_db_path,
                archive_dir=incident_archive_dir,
                retention_days=incident_retention_days,
                auto_archive_on_overflow=auto_archive_on_overflow,
            )
            if incident_db_path is not None
            else None
        )
        if self._store is not None:
            for rec in self._store.load_recent(limit=self.max_incidents):
                self._incidents[rec.incident_key] = rec
            self._seq = max(len(self._incidents), self._store.max_seq())

    @staticmethod
    def make_incident_key(result: DetectionResult) -> str:
        if result.decision_breakdown.correlated_incident_key:
            return result.decision_breakdown.correlated_incident_key
        cat = result.attack_category or "NONE"
        return f"{result.host_scope}|{result.verdict.value}|{cat}|{result.dst_ip}:{result.dst_port}|{result.protocol}"

    def record(
        self,
        alert: StructuredThreatAlert,
    ) -> tuple[bool, IncidentHistoryRecord]:
        """Record an alert and return ``(is_new_incident, current_incident_record)``."""
        with self._lock:
            existing = self._incidents.get(alert.incident_key)
            if existing is not None:
                delta_sec = (alert.timestamp_utc - existing.last_seen_utc).total_seconds()
                if 0.0 <= delta_sec <= self.dedup_window_seconds:
                    new_count = existing.occurrence_count + 1
                    merged_alert = alert.model_copy(
                        update={
                            "alert_id": existing.latest_alert.alert_id,
                            "first_seen_utc": existing.first_seen_utc,
                            "last_seen_utc": alert.timestamp_utc,
                            "occurrence_count": new_count,
                        }
                    )
                    updated = IncidentHistoryRecord(
                        incident_id=existing.incident_id,
                        incident_key=existing.incident_key,
                        status="UPDATED",
                        first_seen_utc=existing.first_seen_utc,
                        last_seen_utc=alert.timestamp_utc,
                        occurrence_count=new_count,
                        latest_alert=merged_alert,
                    )
                    self._incidents[alert.incident_key] = updated
                    self._incidents.move_to_end(alert.incident_key)
                    self._deduplicated_count += 1
                    self._seq += 1
                    seq_snap = self._seq
                    self._persist_record(updated, seq=seq_snap)
                    return False, updated

            self._seq += 1
            seq_snap = self._seq
            inc_id = f"inc-{hashlib.sha1(f'{alert.incident_key}:{seq_snap}'.encode('utf-8')).hexdigest()[:10]}"
            record = IncidentHistoryRecord(
                incident_id=inc_id,
                incident_key=alert.incident_key,
                status="OPEN",
                first_seen_utc=alert.timestamp_utc,
                last_seen_utc=alert.timestamp_utc,
                occurrence_count=1,
                latest_alert=alert,
            )
            while len(self._incidents) >= self.max_incidents:
                self._incidents.popitem(last=False)
            self._incidents[alert.incident_key] = record
            self._incidents.move_to_end(alert.incident_key)
            self._persist_record(record, seq=seq_snap)
            return True, record

    def _persist_record(self, record: IncidentHistoryRecord, *, seq: int) -> None:
        if self._store is None:
            return
        try:
            self._store.upsert_incident(record, seq=seq, max_incidents=self.max_incidents)
        except Exception as exc:
            self._fallback_persistence_errors += 1
            self._last_fallback_persistence_error = f"Incident DB write failed cleanly: {exc}"
            logger.warning("%s", self._last_fallback_persistence_error)

    def list_incidents(self, limit: int = 100) -> list[IncidentHistoryRecord]:
        with self._lock:
            items = list(self._incidents.values())
        items.reverse()
        return items[:limit]

    @property
    def deduplicated_count(self) -> int:
        with self._lock:
            return self._deduplicated_count

    def get_persistence_status(self) -> dict[str, Any]:
        if self._store is None:
            return {
                "enabled": False,
                "persistence_errors": self._fallback_persistence_errors,
                "persistence_degraded": self._fallback_persistence_errors > 0,
                "last_persistence_error": self._last_fallback_persistence_error,
            }
        status = dict(self._store.get_status())
        total_errors = int(status.get("persistence_errors", 0)) + self._fallback_persistence_errors
        status["persistence_errors"] = total_errors
        status["persistence_degraded"] = bool(status.get("persistence_degraded")) or (total_errors > 0)
        if not status.get("last_persistence_error") and self._last_fallback_persistence_error:
            status["last_persistence_error"] = self._last_fallback_persistence_error
        return status

    def close(self) -> None:
        if self._store is not None:
            self._store.close()


class NetSentinelPipeline:
    """Connects capture, preprocessing, device baselines, ML/OOD, alerts, and dashboard outputs."""

    def __init__(
        self,
        collector: CollectorProtocol | None = None,
        preprocessor: PreprocessorProtocol | None = None,
        baseline_tracker: LocalBaselineTracker | None = None,
        model_manager: ModelManager | None = None,
        *,
        model_bundle_dir: str | Path | None = None,
        model_search_roots: Sequence[str | Path] | None = None,
        auto_discover_models: bool = False,
        verify_checksums: bool = True,
        strict_feature_parity: bool = False,
        detection_engine: DetectionEngine | None = None,
        dashboard_consumers: Sequence[DashboardConsumerProtocol] | None = None,
        dedup_window_seconds: float = 120.0,
        max_incidents: int = 1000,
        incident_db_path: str | Path | None = None,
        incident_archive_dir: str | Path | None = None,
        incident_retention_days: float | None = None,
        auto_archive_on_overflow: bool = True,
        max_activity_events: int = 500,
        max_pending_batches: int = 32,
        explain_mode: str = "flagged_only",
        selection_policy: ModelSelectionPolicy | None = None,
        deployment_mode: DeploymentMode = "endpoint",
        capture_topology: str = "local_nic",
    ) -> None:
        self.collector = collector
        self.baseline_tracker = baseline_tracker
        self.strict_feature_parity = bool(strict_feature_parity)
        self.dashboard_consumers: list[DashboardConsumerProtocol] = list(dashboard_consumers or ())
        self.deduplicator = AlertDeduplicator(
            dedup_window_seconds=dedup_window_seconds,
            max_incidents=max_incidents,
            incident_db_path=incident_db_path,
            incident_archive_dir=incident_archive_dir,
            incident_retention_days=incident_retention_days,
            auto_archive_on_overflow=auto_archive_on_overflow,
        )

        self._model_load_error: str | None = None
        self._deployment_mode: DeploymentMode = deployment_mode
        self._capture_topology: str = str(capture_topology or "local_nic")
        self._selection_decision: ModelSelectionDecision | None = None
        expected_bs = CANONICAL_BYTE_SEMANTICS if self.strict_feature_parity else None
        host_env = inspect_host_environment(
            deployment_mode=self._deployment_mode,
            capture_topology=self._capture_topology,
            capture_interface=getattr(getattr(collector, "config", None), "interface", None),
        )
        roots = tuple(model_search_roots) if model_search_roots is not None else ("models/v2", "models")

        if model_manager is not None:
            if self.strict_feature_parity:
                verify_feature_definition_compatibility(
                    getattr(model_manager, "feature_definition", None),
                    manifest_byte_semantics=getattr(model_manager, "byte_semantics", None)
                    or model_manager.training_provenance.get("byte_semantics"),
                    expected_byte_semantics=CANONICAL_BYTE_SEMANTICS,
                    strict=True,
                )
            self.model_manager: ModelManager | None = model_manager
            self._selection_decision = ModelSelectionDecision(
                policy_version=(selection_policy.policy_version if selection_policy else "2.0.0-explicit-manager"),
                selection_mode="manual_override",
                selected_profile_id=Path(model_manager.bundle_dir).name if model_manager.bundle_dir else model_manager.bundle_version,
                selected_bundle_dir=model_manager.bundle_dir,
                selected_bundle_version=model_manager.bundle_version,
                fallback_to_baseline_only=False,
                environment=host_env,
                reasons=[f"Caller injected pre-loaded ModelManager ({model_manager.bundle_version})."],
            )
            try:
                setattr(self.model_manager, "selection_decision", self._selection_decision.model_dump(mode="json"))
            except Exception:
                pass
        elif model_bundle_dir is not None:
            try:
                self.model_manager = ModelManager.load_bundle(
                    model_bundle_dir,
                    verify_checksums=verify_checksums,
                    expected_byte_semantics=expected_bs,
                    strict_feature_parity=self.strict_feature_parity,
                )
                self._selection_decision = ModelSelectionDecision(
                    policy_version=(selection_policy.policy_version if selection_policy else "2.0.0-manual-bundle"),
                    selection_mode="manual_override",
                    selected_profile_id=Path(model_bundle_dir).name,
                    selected_bundle_dir=str(model_bundle_dir),
                    selected_bundle_version=self.model_manager.bundle_version,
                    fallback_to_baseline_only=False,
                    environment=host_env,
                    reasons=[f"Explicit bundle directory selected: {Path(model_bundle_dir).name}."],
                )
                try:
                    setattr(self.model_manager, "selection_decision", self._selection_decision.model_dump(mode="json"))
                except Exception:
                    pass
            except (ModelIntegrityError, SchemaValidationError, OSError, ValueError) as exc:
                self._model_load_error = f"Model bundle load failed ({model_bundle_dir}): {exc}"
                logger.warning("%s; operating in local-baseline-only mode.", self._model_load_error)
                self.model_manager = None
                self._selection_decision = ModelSelectionDecision(
                    policy_version=(selection_policy.policy_version if selection_policy else "2.0.0-manual-bundle"),
                    selection_mode="manual_override",
                    selected_profile_id=Path(model_bundle_dir).name,
                    selected_bundle_dir=str(model_bundle_dir),
                    selected_bundle_version="error-baseline-only",
                    fallback_to_baseline_only=True,
                    environment=host_env,
                    reasons=[self._model_load_error],
                    warnings=["Manual bundle failed validation; safe local-baseline-only fallback engaged."],
                )
        elif auto_discover_models or selection_policy is not None:
            eff_policy = selection_policy or ModelSelectionPolicy(deployment_mode=self._deployment_mode)
            loaded_mm, decision = AdaptiveModelSelector.select_and_load(
                search_roots=roots,
                policy=eff_policy,
                environment=host_env,
                verify_checksums=verify_checksums,
                expected_byte_semantics=expected_bs,
                strict_feature_parity=self.strict_feature_parity,
            )
            self._selection_decision = decision
            self.model_manager = loaded_mm
            if self.model_manager is not None:
                try:
                    setattr(self.model_manager, "selection_decision", decision.model_dump(mode="json"))
                except Exception:
                    pass
            else:
                self._model_load_error = "; ".join(decision.reasons) if decision.reasons else "No usable model bundle."
                logger.info("%s; operating in local-baseline-only mode.", self._model_load_error)
        else:
            self.model_manager = None
            self._selection_decision = ModelSelectionDecision(
                policy_version="2.0.0-baseline-only",
                selection_mode="baseline_only",
                selected_profile_id="baseline-only",
                selected_bundle_version="unavailable-baseline-only",
                fallback_to_baseline_only=True,
                environment=host_env,
                reasons=["ML auto-discovery disabled; operating in local-baseline-only mode."],
            )

        if preprocessor is not None:
            self.preprocessor: PreprocessorProtocol = preprocessor
        else:
            from data_pipeline.config import FeatureEngineeringConfig, PreprocessingConfig
            from data_pipeline.preprocessing import FlowPreprocessor

            loaded_prep = None
            if self.model_manager is not None:
                try:
                    loaded_prep = self.model_manager.load_preprocessor()
                except Exception as exc:
                    logger.warning("Could not load bundle preprocessor metadata: %s", exc)
            self.preprocessor = loaded_prep or FlowPreprocessor(
                config=PreprocessingConfig(
                    missing_policy="reject",
                    inf_policy="reject",
                    bound_violation_policy="reject",
                    scaling_strategy="none",
                ),
                feature_config=FeatureEngineeringConfig(),
            )

        if detection_engine is not None:
            self.detection_engine: DetectionEngine | None = detection_engine
        elif self.model_manager is not None:
            sel_meta = None
            if self._selection_decision is not None:
                sel_meta = {
                    "selected_model_id": self._selection_decision.selected_profile_id,
                    "selected_model_version": self._selection_decision.selected_bundle_version,
                    "selection_mode": self._selection_decision.selection_mode,
                    "policy_version": self._selection_decision.policy_version,
                }
            self.detection_engine = DetectionEngine(
                model_manager=self.model_manager,
                baseline_tracker=self.baseline_tracker,
                explain_mode=explain_mode,  # type: ignore[arg-type]
                selection_metadata=sel_meta,
            )
        else:
            self.detection_engine = None

        self._lock = threading.RLock()
        self._activity_buffer: deque[NetworkActivityEvent] = deque(maxlen=max(1, max_activity_events))
        self._last_verdict_by_scope: dict[str, Verdict] = {}
        self._last_identity_source_by_scope: dict[str, str] = {}
        self._last_device_id_by_scope: dict[str, str | None] = {}
        self._last_verified_mac_by_scope: dict[str, str | None] = {}
        self._alert_seq: int = 0
        self._batches_submitted: int = 0
        self._flows_submitted: int = 0
        self._batches_processed: int = 0
        self._flows_processed: int = 0
        self._batches_dropped_queue_full: int = 0
        self._flows_dropped_queue_full: int = 0
        self._queue_high_water_mark: int = 0
        self._max_pending_batches: int = max(1, int(max_pending_batches))
        self._inference_errors: int = 0
        self._last_processing_error: str | None = None
        self._last_model_outputs: ModelOutputsSummary | None = None
        self._acknowledged_dropped_batches: int = 0
        self._acknowledged_inference_errors: int = 0
        self._batches_processed_since_overflow: int = 0
        self._last_overflow_utc: datetime | None = None
        self._last_recovery_utc: datetime | None = None
        self._batch_latencies_ms: deque[float] = deque(maxlen=256)
        self._last_batch_latency_ms: float = 0.0

        self._pending_queue: queue.Queue[list[RawNetworkFlow]] = queue.Queue(
            maxsize=self._max_pending_batches
        )
        self._stop_event = threading.Event()
        self._worker_thread: threading.Thread | None = None

        self._capture_lifecycle_lock = threading.RLock()
        self._capture_state: CaptureState = CaptureState.STOPPED
        self._capture_error: str | None = None
        self._capture_interface: str | None = None
        self._capture_stop_event = threading.Event()
        self._capture_thread: threading.Thread | None = None

    @property
    def ml_available(self) -> bool:
        return self.detection_engine is not None and self.model_manager is not None

    @property
    def model_load_error(self) -> str | None:
        return self._model_load_error

    @property
    def capture_state(self) -> CaptureState:
        with self._lock:
            return self._capture_state

    @property
    def capture_error(self) -> str | None:
        with self._lock:
            return self._capture_error

    @property
    def capture_interface(self) -> str | None:
        with self._lock:
            return self._capture_interface

    @property
    def is_capturing(self) -> bool:
        with self._lock:
            return self._capture_state is CaptureState.RUNNING

    def _feature_parity_info(self) -> dict[str, Any]:
        """Describe feature byte-semantics parity between loaded model bundle and live collector."""
        if self.model_manager is None:
            return {
                "parity_status": "baseline_only_no_model",
                "live_byte_semantics": "l3_ip_total",
                "model_byte_semantics": None,
                "warning": None,
            }
        raw_model_bs = (
            getattr(self.model_manager, "byte_semantics", None)
            if getattr(self.model_manager, "byte_semantics", None) not in (None, "unknown")
            else self.model_manager.training_provenance.get("byte_semantics")
        )
        model_bs = str(raw_model_bs).strip() if raw_model_bs else None
        if model_bs == "l3_ip_total":
            return {
                "parity_status": "l3_ip_total_aligned",
                "live_byte_semantics": "l3_ip_total",
                "model_byte_semantics": model_bs,
                "warning": None,
            }
        if model_bs is not None:
            return {
                "parity_status": "byte_semantics_mismatch",
                "live_byte_semantics": "l3_ip_total",
                "model_byte_semantics": model_bs,
                "warning": (
                    f"Feature byte-semantics mismatch: model was trained with '{model_bs}' "
                    "while live collector emits 'l3_ip_total' (L3+L4+payload)."
                ),
            }
        return {
            "parity_status": "unknown_model_byte_semantics",
            "live_byte_semantics": "l3_ip_total",
            "model_byte_semantics": None,
            "warning": (
                "Loaded model bundle does not declare training byte_semantics; "
                "cannot verify parity with live 'l3_ip_total' flows."
            ),
        }

    def start(self) -> None:
        """Start optional non-blocking background flow-processing worker thread."""
        with self._lock:
            if self._worker_thread is not None and self._worker_thread.is_alive():
                return
            self._stop_event.clear()
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name="netsentinel-detection-pipeline",
                daemon=True,
            )
            self._worker_thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Stop background inference worker cleanly without dropping already queued batches."""
        with self._lock:
            worker = self._worker_thread
            self._worker_thread = None
            self._stop_event.set()
        if worker is not None and worker.is_alive():
            worker.join(timeout=max(0.1, float(timeout)))
        self._drain_pending()

    def start_capture(
        self,
        *,
        interface: str | None = None,
        collector_factory: Callable[[str | None], CollectorProtocol] | None = None,
        poll_batch_size: int = 64,
        poll_timeout_sec: float = 0.25,
    ) -> Any:
        """Start passive network capture and connect collector batches to the pipeline worker."""
        if poll_batch_size < 1:
            raise ValueError("poll_batch_size must be >= 1.")
        if poll_timeout_sec <= 0.0:
            raise ValueError("poll_timeout_sec must be > 0.0.")

        with self._capture_lifecycle_lock:
            with self._lock:
                if self._capture_state in (CaptureState.STARTING, CaptureState.RUNNING):
                    if (
                        self._capture_thread is not None
                        and self._capture_thread.is_alive()
                        and self.collector is not None
                        and getattr(self.collector, "is_running", True)
                    ):
                        return getattr(self.collector, "resolved_interface", None)
                if self._capture_state is CaptureState.STOPPING:
                    raise RuntimeError("Capture is currently stopping; wait before restarting.")
                self._capture_state = CaptureState.STARTING
                self._capture_error = None
                self._capture_stop_event.clear()

            if self.collector is None:
                if collector_factory is not None:
                    self.collector = collector_factory(interface)
                else:
                    from agent.network_collector import CollectorConfig, NetworkCollector

                    self.collector = NetworkCollector(
                        config=CollectorConfig(
                            interface=interface,
                            idle_timeout_sec=15.0,
                            fin_timeout_sec=2.0,
                            expiration_poll_interval_sec=0.25,
                        )
                    )

            self.start()

            try:
                start_fn = getattr(self.collector, "start", None)
                iface_info = start_fn() if callable(start_fn) else getattr(self.collector, "resolved_interface", None)
            except Exception as exc:
                with self._lock:
                    self._capture_state = CaptureState.ERROR
                    self._capture_error = str(exc)
                logger.warning("Failed to start passive capture on pipeline: %s", exc)
                raise

            resolved_name = getattr(iface_info, "name", None) or interface or getattr(
                getattr(self.collector, "config", None), "interface", None
            ) or "auto"
            cap_thread = threading.Thread(
                target=self._capture_loop,
                args=(poll_batch_size, poll_timeout_sec),
                name="netsentinel-capture-pump",
                daemon=True,
            )
            with self._lock:
                self._capture_interface = str(resolved_name)
                self._capture_thread = cap_thread
                self._capture_state = CaptureState.RUNNING
            cap_thread.start()
            return iface_info

    def stop_capture(self, timeout: float = 3.0) -> None:
        """Stop passive capture, flush active collector flows, and drain pipeline worker cleanly."""
        with self._capture_lifecycle_lock:
            with self._lock:
                cap_thread = self._capture_thread
                collector = self.collector
                already_idle = (
                    self._capture_state in (CaptureState.STOPPED, CaptureState.ERROR)
                    and (cap_thread is None or not cap_thread.is_alive())
                    and (collector is None or not getattr(collector, "is_running", False))
                )
                if already_idle:
                    self._capture_thread = None
                    return
                self._capture_state = CaptureState.STOPPING
                self._capture_stop_event.set()
                self._capture_thread = None

            stop_error: str | None = None
            if collector is not None and hasattr(collector, "stop"):
                try:
                    collector.stop()
                except Exception as exc:
                    stop_error = f"Collector stop error: {exc}"
                    logger.warning("%s", stop_error)

            if cap_thread is not None and cap_thread.is_alive():
                cap_thread.join(timeout=max(0.1, float(timeout)))

            if collector is not None:
                for _ in range(20):
                    try:
                        tail_flows = collector.collect_batch(max_flows=500, timeout_sec=0.05)
                    except Exception:
                        break
                    if not tail_flows:
                        break
                    self.submit_flows(tail_flows)

            self.stop(timeout=timeout)

            with self._lock:
                if stop_error is not None:
                    self._capture_state = CaptureState.ERROR
                    self._capture_error = stop_error
                else:
                    self._capture_state = CaptureState.STOPPED

    def shutdown(self, timeout: float = 3.0, close_baseline: bool = False, close_incidents: bool = True) -> None:
        """Gracefully stop capture, drain worker queues, and close persistent SQLite stores cleanly."""
        self.stop_capture(timeout=timeout)
        self.stop(timeout=timeout)
        if close_baseline and self.baseline_tracker is not None:
            self.baseline_tracker.close()
        if close_incidents:
            self.deduplicator.close()

    def _capture_loop(self, poll_batch_size: int, poll_timeout_sec: float) -> None:
        collector = self.collector
        if collector is None:
            return
        while not self._capture_stop_event.is_set():
            try:
                flows = collector.collect_batch(
                    max_flows=poll_batch_size,
                    timeout_sec=poll_timeout_sec,
                )
            except Exception as exc:
                if not self._capture_stop_event.is_set():
                    with self._lock:
                        self._capture_state = CaptureState.ERROR
                        self._capture_error = f"Capture polling error: {exc}"
                    logger.warning("Capture polling failed: %s", exc)
                break

            if flows:
                self.submit_flows(flows)

            if not self._capture_stop_event.is_set() and hasattr(collector, "is_running"):
                if not getattr(collector, "is_running", True):
                    err_detail = "Collector stopped unexpectedly."
                    if hasattr(collector, "get_metrics"):
                        try:
                            metrics = collector.get_metrics()
                            if getattr(metrics, "last_error", None):
                                err_detail = str(metrics.last_error)
                        except Exception:
                            pass
                    with self._lock:
                        self._capture_state = CaptureState.ERROR
                        self._capture_error = err_detail
                    break

    def submit_flows(
        self,
        raw_flows: Sequence[RawNetworkFlow],
        *,
        block: bool = False,
        timeout: float = 0.0,
    ) -> bool:
        """Enqueue flows for background inference while tracking queue telemetry and overflow drops."""
        if not raw_flows:
            return True
        batch = list(raw_flows)
        flow_cnt = len(batch)
        with self._lock:
            self._batches_submitted += 1
            self._flows_submitted += flow_cnt
        try:
            if block:
                self._pending_queue.put(batch, block=True, timeout=max(0.0, float(timeout)))
            else:
                self._pending_queue.put_nowait(batch)
            with self._lock:
                q_now = self._pending_queue.qsize()
                if q_now > self._queue_high_water_mark:
                    self._queue_high_water_mark = q_now
            return True
        except queue.Full:
            with self._lock:
                self._batches_dropped_queue_full += 1
                self._flows_dropped_queue_full += flow_cnt
                self._last_overflow_utc = utc_now()
                self._batches_processed_since_overflow = 0
                self._last_recovery_utc = None
                if self._max_pending_batches > self._queue_high_water_mark:
                    self._queue_high_water_mark = self._max_pending_batches
                drop_batches = self._batches_dropped_queue_full
                drop_flows = self._flows_dropped_queue_full
            if drop_batches in (1, 2, 5, 10, 25, 50) or drop_batches % 100 == 0:
                logger.warning(
                    "Pipeline bounded queue full (capacity=%d): dropped batch #%d (%d cumulative dropped flows) — monitoring DEGRADED.",
                    self._max_pending_batches,
                    drop_batches,
                    drop_flows,
                )
            return False

    def acknowledge_degraded_state(self) -> bool:
        """Clear acknowledged overflow/error alerts once active overload and capture errors have cleared.

        Returns True if the degraded warning was acknowledged (or was already clear);
        returns False when queue saturation or capture errors remain active.
        Cumulative dropped-batch and dropped-flow counters are preserved for auditability.
        """
        with self._lock:
            pending = self._pending_queue.qsize()
            unack_drops = max(0, self._batches_dropped_queue_full - self._acknowledged_dropped_batches)
            active_overload = (pending >= self._max_pending_batches) or (
                unack_drops > 0 and self._batches_processed_since_overflow == 0
            )
            if self._capture_state is CaptureState.ERROR or active_overload:
                return False
            self._acknowledged_dropped_batches = self._batches_dropped_queue_full
            self._acknowledged_inference_errors = self._inference_errors
            return True

    def get_queue_telemetry(self) -> dict[str, Any]:
        """Return thread-safe bounded-queue telemetry and explicit degraded-monitoring status."""
        with self._lock:
            pending = self._pending_queue.qsize()
            hwm = max(self._queue_high_water_mark, pending)
            unack_drops = max(0, self._batches_dropped_queue_full - self._acknowledged_dropped_batches)
            unack_errors = max(0, self._inference_errors - self._acknowledged_inference_errors)
            active_overload = (pending >= self._max_pending_batches) or (
                unack_drops > 0 and self._batches_processed_since_overflow == 0
            )
            recovered_since_overflow = (
                self._batches_dropped_queue_full > 0
                and pending == 0
                and self._batches_processed_since_overflow > 0
                and self._capture_state is not CaptureState.ERROR
            )
            can_acknowledge = (
                (unack_drops > 0 or unack_errors > 0)
                and not active_overload
                and self._capture_state is not CaptureState.ERROR
            )
            degraded_reasons: list[str] = []
            if pending >= self._max_pending_batches and unack_drops == 0:
                degraded_reasons.append(
                    f"Bounded queue saturated ({pending}/{self._max_pending_batches} pending batches)."
                )
            if unack_drops > 0:
                recovery_note = (
                    " (RECOVERED, awaiting acknowledgment)"
                    if recovered_since_overflow
                    else ""
                )
                degraded_reasons.append(
                    f"Bounded queue overflow{recovery_note}: dropped {self._batches_dropped_queue_full} batch(es) "
                    f"({self._flows_dropped_queue_full} flow(s)) at capacity {self._max_pending_batches}."
                )
            if unack_errors > 0:
                degraded_reasons.append(
                    f"Pipeline processing error(s) ({self._inference_errors}): "
                    f"{self._last_processing_error or 'see logs'}."
                )
            if self._capture_state is CaptureState.ERROR:
                degraded_reasons.append(
                    f"Live capture error: {self._capture_error or 'capture failed'}."
                )
            pers_status = self.deduplicator.get_persistence_status()
            if pers_status.get("persistence_degraded"):
                degraded_reasons.append(
                    f"Incident SQLite persistence error: {pers_status.get('last_persistence_error') or 'write/read failure'}."
                )
            return {
                "batches_submitted": self._batches_submitted,
                "batches_processed": self._batches_processed,
                "batches_dropped_queue_full": self._batches_dropped_queue_full,
                "unacknowledged_dropped_batches": unack_drops,
                "flows_submitted": self._flows_submitted,
                "flows_processed": self._flows_processed,
                "flows_dropped_queue_full": self._flows_dropped_queue_full,
                "pending_batches": pending,
                "max_pending_batches": self._max_pending_batches,
                "queue_high_water_mark": hwm,
                "processing_errors": self._inference_errors,
                "unacknowledged_processing_errors": unack_errors,
                "last_processing_error": self._last_processing_error,
                "active_overload": active_overload,
                "recovered_since_overflow": recovered_since_overflow,
                "can_acknowledge_degraded": can_acknowledge,
                "batches_processed_since_overflow": self._batches_processed_since_overflow,
                "last_overflow_utc": self._last_overflow_utc.isoformat() if self._last_overflow_utc else None,
                "last_recovery_utc": self._last_recovery_utc.isoformat() if self._last_recovery_utc else None,
                "last_batch_latency_ms": round(self._last_batch_latency_ms, 3),
                "mean_batch_latency_ms": round(
                    sum(self._batch_latencies_ms) / len(self._batch_latencies_ms), 3
                )
                if self._batch_latencies_ms
                else 0.0,
                "p95_batch_latency_ms": round(
                    sorted(self._batch_latencies_ms)[int(0.95 * (len(self._batch_latencies_ms) - 1))], 3
                )
                if self._batch_latencies_ms
                else 0.0,
                "max_batch_latency_ms": round(max(self._batch_latencies_ms), 3)
                if self._batch_latencies_ms
                else 0.0,
                "degraded_monitoring": bool(degraded_reasons),
                "degraded_reasons": degraded_reasons,
                "incident_persistence": pers_status,
            }

    def collect_and_analyze_once(
        self,
        max_flows: int = 100,
        timeout_sec: float = 1.0,
        update_baseline: bool = True,
    ) -> PipelineBatchOutput:
        """Poll collector for up to ``max_flows`` and run synchronous end-to-end analysis."""
        if self.collector is None:
            raise RuntimeError("No collector configured on NetSentinelPipeline.")
        flows = self.collector.collect_batch(max_flows=max_flows, timeout_sec=timeout_sec)
        return self.process_flows(flows, update_baseline=update_baseline)

    def process_flows(
        self,
        raw_flows: Sequence[RawNetworkFlow],
        update_baseline: bool = True,
    ) -> PipelineBatchOutput:
        """Process raw flows through preprocessing, baseline, ML/OOD, fusion, alerts & snapshot."""
        if not raw_flows:
            return PipelineBatchOutput(
                report=None,
                snapshot=self.get_dashboard_snapshot(),
                ml_available=self.ml_available,
            )

        t_proc0 = time.perf_counter()
        batch: ProcessedFlowBatch = self.preprocessor.transform(raw_flows)
        verify_schema_compatibility(batch.schema_version, batch.schema_hash)
        if not batch.records:
            return PipelineBatchOutput(
                report=None,
                snapshot=self.get_dashboard_snapshot(),
                ml_available=self.ml_available,
                warnings=["All flows rejected during canonical preprocessing."],
            )

        flow_by_id = {f.flow_id: f for f in raw_flows}
        meta_by_id = {m.flow_id: m for m in batch.records}
        warnings: list[str] = []
        parity_info = self._feature_parity_info()
        if parity_info.get("warning"):
            warnings.append(str(parity_info["warning"]))

        if self.detection_engine is not None:
            report = self.detection_engine.analyze_batch(batch, update_baseline=update_baseline)
            ml_ok = True
        else:
            ml_ok = False
            reason = self._model_load_error or "No ML model bundle loaded; operating in passive local-baseline-only mode."
            warnings.append(reason)
            report = self._analyze_baseline_only(batch, reason=reason, update_baseline=update_baseline)

        activity_events: list[NetworkActivityEvent] = []
        new_alerts: list[StructuredThreatAlert] = []
        updated_incidents: list[IncidentHistoryRecord] = []

        for result in report.results:
            raw_flow = flow_by_id.get(result.flow_id)
            meta = meta_by_id.get(result.flow_id)
            total_pkts = (raw_flow.total_fwd_packets + raw_flow.total_bwd_packets) if raw_flow else 0
            total_bytes = (raw_flow.total_fwd_bytes + raw_flow.total_bwd_bytes) if raw_flow else 0
            dur_ms = raw_flow.flow_duration_ms if raw_flow else 0.0
            device_id = meta.device_id if meta else (raw_flow.device_id if raw_flow else None)
            identity_status = meta.identity_status if meta else (raw_flow.identity_status if raw_flow else "unspecified")
            src_mac = meta.src_mac if meta else (raw_flow.src_mac if raw_flow else None)
            verified_mac = meta.verified_mac if meta else (raw_flow.verified_mac if raw_flow else None)
            iface = meta.interface_name if meta else (raw_flow.interface_name if raw_flow else "default")

            evt = NetworkActivityEvent(
                event_id=f"evt-{result.flow_id}",
                flow_id=result.flow_id,
                timestamp_utc=result.timestamp_utc,
                device_id=device_id,
                host_scope=result.host_scope,
                identity_source=result.baseline_context.identity_source,
                identity_status=identity_status,
                src_mac=src_mac,
                verified_mac=verified_mac,
                src_ip=result.src_ip,
                dst_ip=result.dst_ip,
                src_port=result.src_port,
                dst_port=result.dst_port,
                protocol=result.protocol,
                total_packets=total_pkts,
                total_bytes=total_bytes,
                flow_duration_ms=dur_ms,
                verdict=result.verdict,
                severity=result.severity,
                ml_available=ml_ok,
            )
            activity_events.append(evt)

            with self._lock:
                self._activity_buffer.append(evt)
                self._last_verdict_by_scope[result.host_scope] = result.verdict
                self._last_identity_source_by_scope[result.host_scope] = result.baseline_context.identity_source
                self._last_device_id_by_scope[result.host_scope] = device_id
                self._last_verified_mac_by_scope[result.host_scope] = verified_mac
                if ml_ok:
                    self._last_model_outputs = result.model_outputs

            if result.verdict is not Verdict.NORMAL:
                alert = self._build_alert(
                    result=result,
                    raw_flow=raw_flow,
                    meta=meta,
                    ml_available=ml_ok,
                    interface_name=iface,
                )
                is_new, inc = self.deduplicator.record(alert)
                updated_incidents.append(inc)
                if is_new:
                    new_alerts.append(alert)

        batch_latency_ms = (time.perf_counter() - t_proc0) * 1000.0
        with self._lock:
            self._batches_processed += 1
            self._flows_processed += len(report.results)
            self._last_batch_latency_ms = batch_latency_ms
            self._batch_latencies_ms.append(batch_latency_ms)
            if self._batches_dropped_queue_full > 0:
                self._batches_processed_since_overflow += 1
                if self._pending_queue.qsize() == 0 and self._last_recovery_utc is None:
                    self._last_recovery_utc = utc_now()

        snapshot = self.get_dashboard_snapshot()
        for consumer in self.dashboard_consumers:
            consumer.publish_report(report)
            if hasattr(consumer, "publish_snapshot"):
                consumer.publish_snapshot(snapshot)

        return PipelineBatchOutput(
            report=report,
            activity_events=activity_events,
            new_alerts=new_alerts,
            updated_incidents=updated_incidents,
            snapshot=snapshot,
            ml_available=ml_ok,
            warnings=warnings,
        )

    def _analyze_baseline_only(
        self,
        batch: ProcessedFlowBatch,
        *,
        reason: str,
        update_baseline: bool,
    ) -> BatchDetectionReport:
        results: list[DetectionResult] = []
        verdict_counts = {v.value: 0 for v in Verdict}
        updates_to_commit: list[tuple[Any, ...]] = []
        valid_slots: list[int] = []

        for idx, meta in enumerate(batch.records):
            row_vec = batch.features[idx]
            if self.baseline_tracker is not None:
                scope, identity_src = self.baseline_tracker.resolve_scope_for_metadata(meta)
                ba = self.baseline_tracker.assess_flow(
                    row_vec,
                    host_scope=scope,
                    now_utc=meta.timestamp_utc,
                    identity_source=identity_src,
                    metadata=meta,
                )
            else:
                scope = meta.host_scope
                ba = BaselineAssessment(
                    host_scope=scope,
                    baseline_status="WARMING_UP",
                    observed_flows=0,
                    warmup_required_flows=200,
                    anomaly_pattern="warming_up",
                    note="Local baseline tracker disabled.",
                )

            if ba.is_anomalous_drift:
                verdict = Verdict.UNUSUAL_BEHAVIOUR
                severity = (
                    Severity.MEDIUM
                    if ba.anomaly_pattern in ("repeated", "sudden_shift")
                    else Severity.LOW
                )
                action = (
                    RecommendedAction.ANALYST_REVIEW
                    if severity is Severity.MEDIUM
                    else RecommendedAction.MONITOR
                )
                reasons = [reason, f"Local device baseline deviation ({ba.anomaly_pattern}): {ba.note}"]
                gates = ["ML_UNAVAILABLE_BASELINE_ONLY", "LOCAL_BASELINE_DRIFT"]
            else:
                verdict = Verdict.NORMAL
                severity = Severity.INFO
                action = RecommendedAction.LOG_ONLY
                reasons = [reason, f"Baseline assessment: {ba.note}"]
                gates = ["ML_UNAVAILABLE_BASELINE_ONLY"]

            if update_baseline and self.baseline_tracker is not None:
                updates_to_commit.append(
                    (row_vec, scope, verdict, 0.0, 0.0, meta.timestamp_utc, meta)
                )
                valid_slots.append(idx)

            neutral_outputs = ModelOutputsSummary(
                rf_binary_attack_prob=0.0,
                xgb_binary_attack_prob=0.0,
                weighted_binary_attack_prob=0.0,
                rf_multiclass_probs={},
                xgb_multiclass_probs={},
                weighted_multiclass_probs={},
                multiclass_attack_prob=0.0,
                isolation_forest_anomaly_score=0.0,
                ood_distance_score=0.0,
                ood_out_of_range_ratio=0.0,
                binary_model_disagreement=0.0,
                multiclass_jsd=0.0,
                normalized_entropy=0.0,
                multiclass_margin=0.0,
            )
            breakdown = DecisionBreakdown(
                binary_fusion_weights={},
                multiclass_fusion_weights={},
                triggered_gates=gates,
                reasons=reasons,
                passive_only=True,
                detection_origin="baseline_only",
            )
            verdict_counts[verdict.value] += 1
            results.append(
                DetectionResult(
                    flow_id=meta.flow_id,
                    timestamp_utc=meta.timestamp_utc,
                    src_ip=meta.src_ip,
                    dst_ip=meta.dst_ip,
                    src_port=meta.src_port,
                    dst_port=meta.dst_port,
                    protocol=meta.protocol,
                    host_scope=scope,
                    verdict=verdict,
                    attack_category=None,
                    severity=severity,
                    recommended_action=action,
                    calibrated_confidence=0.0,
                    uncertainty_score=1.0,
                    model_outputs=neutral_outputs,
                    baseline_context=ba,
                    decision_breakdown=breakdown,
                    explanation=None,
                )
            )

        if update_baseline and self.baseline_tracker is not None and updates_to_commit:
            flags = self.baseline_tracker.update_batch_if_safe(updates_to_commit)
            for idx, was_upd in zip(valid_slots, flags):
                if was_upd:
                    results[idx] = results[idx].model_copy(
                        update={
                            "baseline_context": results[idx].baseline_context.model_copy(
                                update={"updated_baseline": True}
                            )
                        }
                    )

        return BatchDetectionReport(
            schema_version=SCHEMA_VERSION,
            bundle_version="unavailable-baseline-only",
            total_flows=len(results),
            verdict_counts=verdict_counts,
            results=results,
        )

    def _build_alert(
        self,
        *,
        result: DetectionResult,
        raw_flow: RawNetworkFlow | None,
        meta: FlowMetadata | None,
        ml_available: bool,
        interface_name: str,
    ) -> StructuredThreatAlert:
        with self._lock:
            self._alert_seq += 1
            alert_seq = self._alert_seq

        inc_key = AlertDeduplicator.make_incident_key(result)
        alert_id = f"alert-{hashlib.sha1(f'{result.flow_id}:{alert_seq}'.encode('utf-8')).hexdigest()[:12]}"

        if ml_available and self.model_manager is not None:
            meta_bundle = self.model_manager.get_bundle_metadata()
            sup_evidence: dict[str, Any] = {
                "available": True,
                "bundle_version": meta_bundle.bundle_version,
                "rf_binary_attack_prob": result.model_outputs.rf_binary_attack_prob,
                "xgb_binary_attack_prob": result.model_outputs.xgb_binary_attack_prob,
                "weighted_binary_attack_prob": result.model_outputs.weighted_binary_attack_prob,
                "multiclass_attack_prob": result.model_outputs.multiclass_attack_prob,
                "weighted_multiclass_probs": dict(result.model_outputs.weighted_multiclass_probs),
                "binary_model_disagreement": result.model_outputs.binary_model_disagreement,
                "multiclass_jsd": result.model_outputs.multiclass_jsd,
                "detection_origin": result.decision_breakdown.detection_origin,
                "calibration_status": meta_bundle.calibration_status,
                "known_limitations": meta_bundle.known_limitations,
            }
        else:
            sup_evidence = {
                "available": False,
                "reason": self._model_load_error or "no_model_bundle_loaded",
                "known_limitations": dict(KNOWN_DATASET_LIMITATIONS),
            }

        ood_evidence: dict[str, Any] = {
            "available": ml_available,
            "isolation_forest_anomaly_score": result.model_outputs.isolation_forest_anomaly_score if ml_available else None,
            "ood_distance_score": result.model_outputs.ood_distance_score if ml_available else None,
            "ood_out_of_range_ratio": result.model_outputs.ood_out_of_range_ratio if ml_available else None,
        }

        parity_info = self._feature_parity_info()
        feat_meta: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "schema_hash": CANONICAL_SCHEMA_HASH,
            "byte_semantics": "l3_ip_total" if raw_flow is not None else "unknown",
            "parity_status": parity_info["parity_status"],
            "model_byte_semantics": parity_info["model_byte_semantics"],
        }
        if raw_flow is not None:
            feat_meta.update(
                {
                    "flow_duration_ms": raw_flow.flow_duration_ms,
                    "total_fwd_packets": raw_flow.total_fwd_packets,
                    "total_bwd_packets": raw_flow.total_bwd_packets,
                    "total_fwd_bytes": raw_flow.total_fwd_bytes,
                    "total_bwd_bytes": raw_flow.total_bwd_bytes,
                    "src_unique_dst_ports_window": raw_flow.src_unique_dst_ports_window,
                }
            )

        return StructuredThreatAlert(
            alert_id=alert_id,
            incident_key=inc_key,
            timestamp_utc=result.timestamp_utc,
            first_seen_utc=result.timestamp_utc,
            last_seen_utc=result.timestamp_utc,
            occurrence_count=1,
            flow_id=result.flow_id,
            device_id=meta.device_id if meta else (raw_flow.device_id if raw_flow else None),
            host_scope=result.host_scope,
            identity_source=result.baseline_context.identity_source,
            identity_status=meta.identity_status if meta else (raw_flow.identity_status if raw_flow else "unspecified"),
            src_mac=meta.src_mac if meta else (raw_flow.src_mac if raw_flow else None),
            verified_mac=meta.verified_mac if meta else (raw_flow.verified_mac if raw_flow else None),
            src_ip=result.src_ip,
            dst_ip=result.dst_ip,
            src_port=result.src_port,
            dst_port=result.dst_port,
            protocol=result.protocol,
            interface_name=interface_name,
            verdict=result.verdict,
            predicted_class=result.attack_category,
            severity=result.severity,
            recommended_action=result.recommended_action,
            calibrated_confidence=result.calibrated_confidence,
            uncertainty_score=result.uncertainty_score,
            passive_only=True,
            supervised_evidence=sup_evidence,
            baseline_evidence=result.baseline_context,
            ood_evidence=ood_evidence,
            decision_breakdown=result.decision_breakdown,
            explanation=result.explanation,
            feature_metadata=feat_meta,
        )

    def get_dashboard_snapshot(self, activity_limit: int = 100, incident_limit: int = 100) -> DashboardSnapshot:
        """Build a unified typed DashboardSnapshot from bounded internal buffers and SQLite baselines."""
        parity_info = self._feature_parity_info()
        collector_metrics_dict: dict[str, Any] | None = None
        if self.collector is not None and hasattr(self.collector, "get_metrics"):
            try:
                cm = self.collector.get_metrics()
                collector_metrics_dict = asdict(cm) if is_dataclass(cm) else dict(cm)
            except Exception:
                collector_metrics_dict = None

        q_tel = self.get_queue_telemetry()
        with self._lock:
            activity = list(self._activity_buffer)[-activity_limit:]
            activity.reverse()
            verdicts = dict(self._last_verdict_by_scope)
            id_sources = dict(self._last_identity_source_by_scope)
            dev_ids = dict(self._last_device_id_by_scope)
            ver_macs = dict(self._last_verified_mac_by_scope)
            health: dict[str, Any] = {
                "batches_submitted": q_tel["batches_submitted"],
                "batches_processed": q_tel["batches_processed"],
                "batches_dropped_queue_full": q_tel["batches_dropped_queue_full"],
                "flows_submitted": q_tel["flows_submitted"],
                "flows_processed": q_tel["flows_processed"],
                "flows_dropped_queue_full": q_tel["flows_dropped_queue_full"],
                "pending_batches": q_tel["pending_batches"],
                "max_pending_batches": q_tel["max_pending_batches"],
                "queue_high_water_mark": q_tel["queue_high_water_mark"],
                "processing_errors": q_tel["processing_errors"],
                "last_processing_error": q_tel["last_processing_error"],
                "inference_errors": q_tel["processing_errors"],
                "active_overload": q_tel["active_overload"],
                "recovered_since_overflow": q_tel["recovered_since_overflow"],
                "can_acknowledge_degraded": q_tel["can_acknowledge_degraded"],
                "degraded_monitoring": q_tel["degraded_monitoring"],
                "degraded_reasons": list(q_tel["degraded_reasons"]),
                "last_batch_latency_ms": q_tel["last_batch_latency_ms"],
                "mean_batch_latency_ms": q_tel["mean_batch_latency_ms"],
                "p95_batch_latency_ms": q_tel["p95_batch_latency_ms"],
                "max_batch_latency_ms": q_tel["max_batch_latency_ms"],
                "deduplicated_alerts": self.deduplicator.deduplicated_count,
                "incident_persistence": self.deduplicator.get_persistence_status(),
                "model_load_error": self._model_load_error,
                "capture_state": self._capture_state.value,
                "capture_error": self._capture_error,
                "capture_interface": self._capture_interface,
                "deployment_mode": self._deployment_mode,
                "capture_topology": self._capture_topology,
                "model_selection": (
                    self._selection_decision.model_dump(mode="json")
                    if self._selection_decision is not None
                    else None
                ),
                "feature_parity": parity_info,
            }
            if collector_metrics_dict is not None:
                health["collector_metrics"] = collector_metrics_dict

        device_inventory: list[DeviceProfileSummary] = []
        if self.baseline_tracker is not None:
            cap = self.baseline_tracker.get_capacity_status()
            health["baseline_capacity"] = cap
            for sc in self.baseline_tracker.list_scopes():
                scope_name = sc["host_scope"]
                obs = int(sc["observed_flows"])
                req = int(sc["warmup_required_flows"])
                summary = self.baseline_tracker.get_scope_summary(scope_name)
                device_inventory.append(
                    DeviceProfileSummary(
                        host_scope=scope_name,
                        device_id=dev_ids.get(scope_name),
                        verified_mac=ver_macs.get(scope_name),
                        identity_source=id_sources.get(scope_name, "explicit_scope"),
                        baseline_status="READY" if obs >= req else "WARMING_UP",
                        observed_flows=obs,
                        warmup_required_flows=req,
                        baseline_age_seconds=float(sc["baseline_age_seconds"]),
                        first_seen_utc=datetime.fromisoformat(sc["first_seen_utc"]),
                        last_seen_utc=datetime.fromisoformat(sc["last_seen_utc"]),
                        recent_anomaly_count=int(summary["stored_anomaly_events"]) if summary else 0,
                        last_verdict=verdicts.get(scope_name),
                    )
                )

        incidents = self.deduplicator.list_incidents(limit=incident_limit)
        active_alerts = [inc.latest_alert for inc in incidents]

        model_evidence = None
        with self._lock:
            last_outputs = self._last_model_outputs
        if self.model_manager is not None:
            bm = self.model_manager.get_bundle_metadata()
            model_evidence = ModelPredictionEvidence(
                bundle_version=bm.bundle_version,
                schema_version=bm.schema_version,
                schema_hash=bm.schema_hash,
                calibration_status=bm.calibration_status,
                training_provenance=bm.training_provenance,
                known_limitations=bm.known_limitations,
                validation_metrics=bm.validation_metrics,
                decision_policy=bm.decision_policy,
                model_outputs=last_outputs,
            )
        else:
            model_evidence = ModelPredictionEvidence(
                bundle_version="unavailable-baseline-only",
                calibration_status={},
                training_provenance={"error": self._model_load_error or "no_model_bundle_loaded"},
                known_limitations=dict(KNOWN_DATASET_LIMITATIONS),
                validation_metrics={},
                model_outputs=None,
            )

        return DashboardSnapshot(
            schema_version=SCHEMA_VERSION,
            generated_at_utc=utc_now(),
            ml_available=self.ml_available,
            passive_only=True,
            pipeline_health=health,
            recent_activity=activity,
            device_inventory=device_inventory,
            active_alerts=active_alerts,
            incident_history=incidents,
            model_evidence_summary=model_evidence,
        )

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                batch = self._pending_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                self.process_flows(batch)
            except Exception as exc:
                with self._lock:
                    self._inference_errors += 1
                    self._last_processing_error = str(exc)
                logger.warning("Background pipeline batch failed cleanly: %s", exc)
            finally:
                self._pending_queue.task_done()

    def _drain_pending(self) -> None:
        while True:
            try:
                batch = self._pending_queue.get_nowait()
            except queue.Empty:
                break
            try:
                self.process_flows(batch)
            except Exception as exc:
                with self._lock:
                    self._inference_errors += 1
                    self._last_processing_error = str(exc)
                logger.warning("Pipeline drain batch failed cleanly: %s", exc)
            finally:
                self._pending_queue.task_done()
