"""Shared pytest fixtures for NetSentinel AI 2.0 tests."""

from __future__ import annotations

import pytest

from detection.model_manager import ModelManager, TrainingConfig
from detection.schema import validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows


@pytest.fixture(scope="session")
def synthetic_dataset():
    """Session-wide synthetic training dataset conforming to FEATURE_SCHEMA.md."""
    return generate_synthetic_flows(n_per_class=70, seed=42)


@pytest.fixture(scope="session")
def trained_model_manager(synthetic_dataset) -> ModelManager:
    """Session-wide trained and calibrated 5-model ModelManager."""
    df, labels = synthetic_dataset
    X = validate_feature_dataframe(df)
    return ModelManager.fit_from_canonical(
        X,
        labels,
        bundle_version="2.0.0-test",
        config=TrainingConfig(
            random_state=42,
            n_estimators_rf=40,
            max_depth_rf=12,
            n_estimators_xgb=40,
            max_depth_xgb=5,
            calibration_cv=3,
        ),
    )
