"""End-to-end synthetic demonstration of NetSentinel AI 2.0 detection engine.

This script exercises ModelManager, LocalBaselineTracker, DecisionEngine,
ShapExplainer, and DetectionEngine on synthetic canonical data while Vivek's,
Divy's, Ayush's, and Krish's modules are being built independently.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection import (
    DetectionEngine,
    LocalBaselineTracker,
    ModelManager,
    TrainingConfig,
)
from detection.schema import validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows, make_extreme_ood_flow


def main() -> None:
    df_train, y_train = generate_synthetic_flows(n_per_class=90, seed=42)
    X_train = validate_feature_dataframe(df_train)

    manager = ModelManager.fit_from_canonical(
        X_train,
        y_train,
        bundle_version="2.0.0-synthetic-demo",
        config=TrainingConfig(n_estimators_rf=60, n_estimators_xgb=60),
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        bundle_dir = manager.save_bundle(tmp_path / "bundle")
        loaded_manager = ModelManager.load_bundle(bundle_dir, verify_checksums=True)

        baseline = LocalBaselineTracker(
            db_path=tmp_path / "local_baseline.db",
            min_warmup_flows=25,
        )
        engine = DetectionEngine(
            model_manager=loaded_manager,
            baseline_tracker=baseline,
            explain_mode="flagged_only",
        )

        # Warm up baseline with normal synthetic traffic
        df_test, y_test = generate_synthetic_flows(n_per_class=10, seed=99)
        normal_df = df_test[y_test == "NORMAL"].reset_index(drop=True)
        for _ in range(3):
            engine.analyze_batch(normal_df)

        # Evaluate a mixed test batch plus an extreme OOD flow
        sample_df = df_test.iloc[:12].copy()
        sample_df.loc[len(sample_df)] = make_extreme_ood_flow()
        report = engine.analyze_batch(sample_df)

        print("Verdict Counts:", json.dumps(report.verdict_counts, indent=2))
        for res in report.results[:4]:
            print(
                f"{res.flow_id} | verdict={res.verdict.value} | "
                f"category={res.attack_category} | conf={res.calibrated_confidence:.3f} | "
                f"unc={res.uncertainty_score:.3f} | action={res.recommended_action.value}"
            )
        baseline.close()


if __name__ == "__main__":
    main()
