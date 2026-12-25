"""Authoritative bridge to detection.schema and detection.contracts.

When all full ML dependencies (including ``shap`` and ``xgboost``) are installed,
this module simply re-exports directly from ``detection.schema`` and
``detection.contracts``.

If ``detection/__init__.py`` fails to import solely because optional inference
packages (``shap`` or ``xgboost``) are absent from a lightweight ETL environment,
this bridge loads the unmodified ``detection/schema.py`` and ``detection/contracts.py``
source files directly without duplicating definitions or modifying ``detection/``.
"""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_file_module(mod_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not create module spec for {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


try:
    from detection import contracts as _contracts_mod
    from detection import schema as _schema_mod
except ModuleNotFoundError as exc:
    if exc.name not in ("shap", "xgboost"):
        raise
    # Temporarily insert a bare namespace package for 'detection' so
    # detection/contracts.py can resolve 'from detection.schema import ...'
    # without triggering detection/__init__.py's eager shap/xgboost imports.
    _prev_det = sys.modules.get("detection")
    _prev_schema = sys.modules.get("detection.schema")
    _prev_contracts = sys.modules.get("detection.contracts")
    try:
        _ns_pkg = types.ModuleType("detection")
        _ns_pkg.__path__ = [str(_REPO_ROOT / "detection")]
        sys.modules["detection"] = _ns_pkg
        _schema_mod = _load_file_module("detection.schema", _REPO_ROOT / "detection" / "schema.py")
        _contracts_mod = _load_file_module("detection.contracts", _REPO_ROOT / "detection" / "contracts.py")
    finally:
        # Leave detection.schema and detection.contracts cached ONLY if detection wasn't already loaded
        # with another object; restore detection namespace so later real imports are unaffected.
        if _prev_det is not None:
            sys.modules["detection"] = _prev_det
        else:
            sys.modules.pop("detection", None)
        if _prev_schema is not None:
            sys.modules["detection.schema"] = _prev_schema
        if _prev_contracts is not None:
            sys.modules["detection.contracts"] = _prev_contracts

# Re-export authoritative schema definitions
SCHEMA_VERSION = _schema_mod.SCHEMA_VERSION
CANONICAL_BYTE_SEMANTICS = _schema_mod.CANONICAL_BYTE_SEMANTICS
CANONICAL_CLASSES = _schema_mod.CANONICAL_CLASSES
CANONICAL_FEATURE_NAMES = _schema_mod.CANONICAL_FEATURE_NAMES
CANONICAL_FEATURE_SPECS = _schema_mod.CANONICAL_FEATURE_SPECS
CANONICAL_FEATURE_INDEX = _schema_mod.CANONICAL_FEATURE_INDEX
CANONICAL_SCHEMA_HASH = _schema_mod.CANONICAL_SCHEMA_HASH
AttackCategory = _schema_mod.AttackCategory
FeatureCompatibilityError = _schema_mod.FeatureCompatibilityError
SchemaValidationError = _schema_mod.SchemaValidationError
build_canonical_feature_definition = _schema_mod.build_canonical_feature_definition
validate_row_bounds = _schema_mod.validate_row_bounds
validate_feature_matrix = _schema_mod.validate_feature_matrix
verify_feature_definition_compatibility = _schema_mod.verify_feature_definition_compatibility
verify_schema_compatibility = _schema_mod.verify_schema_compatibility

# Re-export authoritative cross-team contracts
FlowMetadata = _contracts_mod.FlowMetadata
PreprocessorProtocol = _contracts_mod.PreprocessorProtocol
ProcessedFlowBatch = _contracts_mod.ProcessedFlowBatch
RawNetworkFlow = _contracts_mod.RawNetworkFlow
