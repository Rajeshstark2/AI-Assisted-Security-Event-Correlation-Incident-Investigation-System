from collections import Counter
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    auc,
    average_precision_score,
    classification_report,
    confusion_matrix,
    precision_recall_curve,
    precision_recall_fscore_support,
    roc_curve,
)
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, label_binarize
from sqlalchemy.orm import Session

from app.core.config import ROOT_DIR, get_settings
from app.models.entities import ModelEvaluation, ModelVersion, SecurityEvent

CORE_FLOW_FEATURE_COLUMNS = [
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_backward_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "flow_bytes_s",
    "flow_packets_s",
]

CIC_COLUMN_ALIASES = {
    "Dst Port": "destination_port",
    "Tot Fwd Pkts": "total_fwd_packets",
    "Tot Bwd Pkts": "total_backward_packets",
    "TotLen Fwd Pkts": "total_length_of_fwd_packets",
    "TotLen Bwd Pkts": "total_length_of_bwd_packets",
    "Flow Byts/s": "flow_bytes_s",
    "Flow Pkts/s": "flow_packets_s",
}


def canonicalize_feature_name(col: str) -> str:
    stripped = col.strip()
    if stripped in CIC_COLUMN_ALIASES:
        return CIC_COLUMN_ALIASES[stripped]
    s = stripped.lower()
    s = re.sub(r"[^a-z0-9]+", "_", s).strip("_")
    return s


def clean_attack_label(raw: Any) -> str:
    text = str(raw).strip()
    # Normalize Latin-1/Windows-1252 en-dash or replacement chars inside CIC-IDS2017 Web Attack labels
    text = re.sub(r"[\x96\u2013\ufffd]+", "-", text)
    text = re.sub(r"\s*-\s*", " - ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def get_cicids2017_directories() -> List[Tuple[str, Path]]:
    settings = get_settings()
    candidates = [
        ("MachineLearningCVE", (ROOT_DIR / "MachineLearningCVE").resolve()),
        ("MachineLearningCSV/MachineLearningCVE", (ROOT_DIR.parent / "MachineLearningCSV" / "MachineLearningCVE").resolve()),
        ("data/datasets", (settings.resolve_path(settings.data_dir) / "datasets").resolve()),
    ]
    seen_paths: Set[Path] = set()
    out: List[Tuple[str, Path]] = []
    for label, path in candidates:
        if path.exists() and path.is_dir() and path not in seen_paths:
            seen_paths.add(path)
            out.append((label, path))
    return out


def list_cicids2017_files() -> List[Dict[str, Any]]:
    files: List[Dict[str, Any]] = []
    seen_names: Set[str] = set()
    for dir_label, folder in get_cicids2017_directories():
        for csv_path in sorted(folder.glob("*.csv")):
            if csv_path.is_file() and csv_path.name not in seen_names:
                seen_names.add(csv_path.name)
                files.append(
                    {
                        "filename": csv_path.name,
                        "directory": dir_label,
                        "path": str(csv_path),
                        "size_bytes": csv_path.stat().st_size,
                    }
                )
    return files


def load_cicids2017_chunked(
    csv_paths: List[Path],
    *,
    chunksize: int = 50_000,
    max_per_class: Optional[int] = 15_000,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.Series, Dict[str, Any]]:
    """
    Chunked streaming loader for multi-file CIC-IDS2017 MachineLearningCVE CSVs.
    - Normalizes column whitespace and duplicate columns ('Fwd Header Length.1').
    - Normalizes malformed en-dash characters in Web Attack labels.
    - Converts +/-inf to NaN for median imputation inside the training pipeline.
    - Deduplicates rows across chunks without materializing all 2.83M rows simultaneously.
    - Never fabricates or substitutes synthetic data.
    """
    if not csv_paths:
        raise ValueError("No CIC-IDS2017 CSV files were provided or found.")

    rng = np.random.default_rng(random_state)
    seen_hashes: Set[int] = set()
    class_frames: Dict[str, List[pd.DataFrame]] = {}
    class_counts: Counter = Counter()

    raw_rows_read = 0
    duplicates_removed = 0
    excluded_columns_log: Dict[str, str] = {}
    feature_columns: Optional[List[str]] = None

    for path in csv_paths:
        if not path.exists():
            raise ValueError(f"Dataset file not found: {path}")

        for chunk in pd.read_csv(path, chunksize=chunksize, low_memory=False, encoding="latin-1"):
            raw_rows_read += len(chunk)

            # Drop duplicate CIC-IDS2017 header column if present
            if " Fwd Header Length.1" in chunk.columns or "Fwd Header Length.1" in chunk.columns:
                dup_col = " Fwd Header Length.1" if " Fwd Header Length.1" in chunk.columns else "Fwd Header Length.1"
                chunk = chunk.drop(columns=[dup_col])
                excluded_columns_log["fwd_header_length_1"] = "Duplicate of Fwd Header Length in raw CIC-IDS2017 CSV"

            rename_map = {col: canonicalize_feature_name(col) for col in chunk.columns}
            chunk = chunk.rename(columns=rename_map)

            # Handle any remaining duplicate canonical column names safely
            if chunk.columns.duplicated().any():
                dup_names = chunk.columns[chunk.columns.duplicated()].tolist()
                for dn in dup_names:
                    excluded_columns_log[f"{dn} (duplicate)"] = "Duplicate column name in raw CSV"
                chunk = chunk.loc[:, ~chunk.columns.duplicated()].copy()

            if "label" not in chunk.columns:
                raise ValueError(f"File '{path.name}' does not contain a 'Label' column.")

            chunk["label"] = chunk["label"].dropna().map(clean_attack_label)
            chunk = chunk[chunk["label"].notna() & (chunk["label"] != "") & (chunk["label"] != "nan")].copy()

            if feature_columns is None:
                feature_columns = [c for c in chunk.columns if c != "label"]

            # Ensure aligned columns across all 8 files
            for fc in feature_columns:
                if fc not in chunk.columns:
                    chunk[fc] = np.nan
            chunk = chunk[feature_columns + ["label"]].copy()

            for fc in feature_columns:
                chunk[fc] = pd.to_numeric(chunk[fc], errors="coerce")
            chunk[feature_columns] = chunk[feature_columns].replace([np.inf, -np.inf], np.nan)

            # Stream deduplication using row hashes
            row_hashes = pd.util.hash_pandas_object(chunk.fillna(-999999.0), index=False).tolist()
            keep_mask = []
            for rh in row_hashes:
                if rh in seen_hashes:
                    duplicates_removed += 1
                    keep_mask.append(False)
                else:
                    seen_hashes.add(rh)
                    keep_mask.append(True)

            dedup_chunk = chunk.loc[keep_mask].reset_index(drop=True)
            if dedup_chunk.empty:
                continue

            for lbl, grp in dedup_chunk.groupby("label"):
                lbl_str = str(lbl)
                if max_per_class is not None:
                    already = class_counts[lbl_str]
                    remaining = max_per_class - already
                    if remaining <= 0:
                        continue
                    if len(grp) > remaining:
                        idx = rng.choice(len(grp), size=remaining, replace=False)
                        grp = grp.iloc[idx]
                class_counts[lbl_str] += len(grp)
                class_frames.setdefault(lbl_str, []).append(grp)

    if not class_frames or feature_columns is None:
        raise ValueError("No valid records remained after preprocessing CIC-IDS2017 CSVs.")

    combined = pd.concat([df for lst in class_frames.values() for df in lst], ignore_index=True)
    # Shuffle deterministically
    combined = combined.sample(frac=1.0, random_state=random_state).reset_index(drop=True)

    X = combined[feature_columns]
    y = combined["label"]

    prep_info = {
        "files_loaded": [p.name for p in csv_paths],
        "raw_rows_read": raw_rows_read,
        "duplicates_removed": duplicates_removed,
        "rows_after_dedup_and_cap": len(combined),
        "max_per_class_cap": max_per_class,
        "excluded_columns": excluded_columns_log,
        "raw_feature_count": len(feature_columns),
    }
    return X, y, prep_info


def _build_estimator(algorithm: str, random_state: int):
    if algorithm == "RandomForestClassifier":
        return (
            RandomForestClassifier(
                n_estimators=120,
                max_depth=22,
                class_weight="balanced_subsample",
                random_state=random_state,
                n_jobs=-1,
            ),
            {
                "n_estimators": 120,
                "max_depth": 22,
                "class_weight": "balanced_subsample",
                "random_state": random_state,
                "scaling": "None (tree ensemble is scale-invariant)",
            },
        )
    if algorithm == "ExtraTreesClassifier":
        return (
            ExtraTreesClassifier(
                n_estimators=120,
                max_depth=22,
                class_weight="balanced_subsample",
                random_state=random_state,
                n_jobs=-1,
            ),
            {
                "n_estimators": 120,
                "max_depth": 22,
                "class_weight": "balanced_subsample",
                "random_state": random_state,
                "scaling": "None (tree ensemble is scale-invariant)",
            },
        )
    if algorithm == "GradientBoostingClassifier":
        return (
            GradientBoostingClassifier(
                n_estimators=80,
                learning_rate=0.1,
                max_depth=4,
                random_state=random_state,
            ),
            {
                "n_estimators": 80,
                "learning_rate": 0.1,
                "max_depth": 4,
                "random_state": random_state,
                "scaling": "None (tree ensemble is scale-invariant)",
            },
        )
    raise ValueError(f"Unsupported algorithm '{algorithm}'")


def _compute_eval_bundle(
    pipeline: Pipeline,
    X_eval: pd.DataFrame,
    y_eval: np.ndarray,
    classes: List[str],
    feature_columns: List[str],
    estimator: Any,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    y_pred = pipeline.predict(X_eval)
    infer_ms = round((time.perf_counter() - t0) * 1000, 2)

    acc = float(accuracy_score(y_eval, y_pred))
    prec, rec, f1, _ = precision_recall_fscore_support(y_eval, y_pred, average="macro", zero_division=0)
    cm = confusion_matrix(y_eval, y_pred, labels=list(range(len(classes))))

    fprs: List[float] = []
    per_class_metrics: List[Dict[str, Any]] = []
    report = classification_report(
        y_eval,
        y_pred,
        labels=list(range(len(classes))),
        target_names=classes,
        output_dict=True,
        zero_division=0,
    )
    total_samples = int(cm.sum())
    for idx, cls_name in enumerate(classes):
        tp = int(cm[idx, idx])
        fp = int(cm[:, idx].sum() - tp)
        fn = int(cm[idx, :].sum() - tp)
        tn = total_samples - tp - fp - fn
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fprs.append(fpr)
        cls_rep = report.get(cls_name, {})
        per_class_metrics.append(
            {
                "class_name": str(cls_name),
                "precision": round(float(cls_rep.get("precision", 0.0)), 4),
                "recall": round(float(cls_rep.get("recall", 0.0)), 4),
                "f1_score": round(float(cls_rep.get("f1-score", 0.0)), 4),
                "false_positive_rate": round(fpr, 4),
                "support": int(cls_rep.get("support", 0)),
            }
        )
    macro_fpr = float(np.mean(fprs)) if fprs else 0.0

    roc_curves: List[Dict[str, Any]] = []
    pr_curves: List[Dict[str, Any]] = []
    try:
        y_proba = pipeline.predict_proba(X_eval)
        y_bin = label_binarize(y_eval, classes=list(range(len(classes))))
        if len(classes) == 2:
            y_bin = np.column_stack([1 - y_bin[:, 0], y_bin[:, 0]])
        for idx, cls_name in enumerate(classes):
            if int(y_bin[:, idx].sum()) == 0 or int((1 - y_bin[:, idx]).sum()) == 0:
                continue
            fpr_arr, tpr_arr, _ = roc_curve(y_bin[:, idx], y_proba[:, idx])
            roc_auc_val = float(auc(fpr_arr, tpr_arr))
            step = max(1, len(fpr_arr) // 25)
            roc_pts = [
                {"fpr": round(float(fpr_arr[k]), 4), "tpr": round(float(tpr_arr[k]), 4)}
                for k in range(0, len(fpr_arr), step)
            ]
            last_pt = {"fpr": round(float(fpr_arr[-1]), 4), "tpr": round(float(tpr_arr[-1]), 4)}
            if roc_pts[-1] != last_pt:
                roc_pts.append(last_pt)
            roc_curves.append({"class_name": str(cls_name), "auc": round(roc_auc_val, 4), "points": roc_pts})

            prec_arr, rec_arr, _ = precision_recall_curve(y_bin[:, idx], y_proba[:, idx])
            ap_val = float(average_precision_score(y_bin[:, idx], y_proba[:, idx]))
            pstep = max(1, len(prec_arr) // 25)
            pr_pts = [
                {"recall": round(float(rec_arr[k]), 4), "precision": round(float(prec_arr[k]), 4)}
                for k in range(0, len(prec_arr), pstep)
            ]
            pr_curves.append({"class_name": str(cls_name), "average_precision": round(ap_val, 4), "points": pr_pts})
    except Exception:
        pass

    feature_importance: List[Dict[str, Any]] = []
    if hasattr(estimator, "feature_importances_"):
        for fname, imp_val in sorted(
            zip(feature_columns, estimator.feature_importances_), key=lambda pair: -pair[1]
        )[:20]:
            feature_importance.append({"feature": fname, "importance": round(float(imp_val), 4)})

    return {
        "sample_count": len(y_eval),
        "accuracy": round(acc, 4),
        "precision_macro": round(float(prec), 4),
        "recall_macro": round(float(rec), 4),
        "f1_macro": round(float(f1), 4),
        "false_positive_rate": round(macro_fpr, 4),
        "inference_time_ms": infer_ms,
        "inference_ms_per_sample": round(infer_ms / max(1, len(y_eval)), 4),
        "confusion_matrix": {"labels": classes, "matrix": cm.tolist()},
        "per_class_metrics": per_class_metrics,
        "roc_curves": roc_curves,
        "pr_curves": pr_curves,
        "feature_importance": feature_importance,
    }


def train_and_compare_cicids_models(
    db: Session,
    *,
    X: pd.DataFrame,
    y_raw: pd.Series,
    prep_info: Dict[str, Any],
    dataset_name: str,
    dataset_source: str,
    dataset_version: str,
    algorithms: Optional[List[str]] = None,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Train and compare candidate classifiers using strict stratified 60/20/20 Train/Validation/Test splits.
    Model selection uses Validation Macro F1 ONLY; the 20% Test set is strictly held out until final evaluation.
    """
    algos = algorithms or ["RandomForestClassifier", "ExtraTreesClassifier"]
    if len(X) < 50:
        raise ValueError("Dataset must contain at least 50 deduplicated rows for stratified train/val/test evaluation.")

    # Filter any class with fewer than 5 samples so stratified 60/20/20 split is mathematically valid
    counts = y_raw.value_counts()
    excluded_rare_classes = {str(k): int(v) for k, v in counts.items() if v < 5}
    if excluded_rare_classes:
        keep_mask = y_raw.isin([k for k, v in counts.items() if v >= 5])
        X = X.loc[keep_mask].reset_index(drop=True)
        y_raw = y_raw.loc[keep_mask].reset_index(drop=True)

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)
    classes = list(label_encoder.classes_)
    if len(classes) < 2:
        raise ValueError("Dataset must contain at least 2 distinct target classes with >= 5 samples each.")

    # Step 1: Split 80% train+val and 20% strictly held-out test
    outer_split = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=random_state)
    train_val_idx, test_idx = next(outer_split.split(X, y))
    X_tv, y_tv = X.iloc[train_val_idx].reset_index(drop=True), y[train_val_idx]
    X_test_raw, y_test = X.iloc[test_idx].reset_index(drop=True), y[test_idx]

    # Step 2: Split 80% train+val into 75% train (=60% overall) and 25% validation (=20% overall)
    inner_split = StratifiedShuffleSplit(n_splits=1, test_size=0.25, random_state=random_state)
    train_idx, val_idx = next(inner_split.split(X_tv, y_tv))
    X_train_raw, y_train = X_tv.iloc[train_idx].reset_index(drop=True), y_tv[train_idx]
    X_val_raw, y_val = X_tv.iloc[val_idx].reset_index(drop=True), y_tv[val_idx]

    # Step 3: Detect zero-variance / all-NaN columns ONLY from X_train (no leakage!)
    excluded_features = dict(prep_info.get("excluded_columns") or {})
    selected_features: List[str] = []
    for col in X_train_raw.columns:
        col_series = X_train_raw[col].dropna()
        if col_series.empty:
            excluded_features[col] = "All values missing/NaN in training split"
        elif col_series.nunique() <= 1:
            excluded_features[col] = "Zero-variance constant feature in training split"
        else:
            selected_features.append(col)

    X_train = X_train_raw[selected_features]
    X_val = X_val_raw[selected_features]
    X_test = X_test_raw[selected_features]

    # Verify zero exact row leakage across train/val/test
    h_train = set(pd.util.hash_pandas_object(X_train.fillna(-999999.0), index=False).tolist())
    h_val = set(pd.util.hash_pandas_object(X_val.fillna(-999999.0), index=False).tolist())
    h_test = set(pd.util.hash_pandas_object(X_test.fillna(-999999.0), index=False).tolist())
    overlap_train_test = len(h_train & h_test)
    overlap_train_val = len(h_train & h_val)

    trained_candidates: List[Dict[str, Any]] = []
    for algo in algos:
        estimator, hyperparams = _build_estimator(algo, random_state)
        pipeline = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("classifier", estimator),
            ]
        )
        t_start = time.perf_counter()
        pipeline.fit(X_train, y_train)
        train_seconds = round(time.perf_counter() - t_start, 3)

        val_metrics = _compute_eval_bundle(pipeline, X_val, y_val, classes, selected_features, estimator)
        test_metrics = _compute_eval_bundle(pipeline, X_test, y_test, classes, selected_features, estimator)
        trained_candidates.append(
            {
                "algorithm": algo,
                "hyperparameters": hyperparams,
                "pipeline": pipeline,
                "train_seconds": train_seconds,
                "val_metrics": val_metrics,
                "test_metrics": test_metrics,
            }
        )

    # Select winning model strictly by Validation Macro F1-score
    best = max(trained_candidates, key=lambda c: (c["val_metrics"]["f1_macro"], c["val_metrics"]["recall_macro"]))

    settings = get_settings()
    artifacts_dir = settings.resolve_path(settings.ml_artifacts_dir)
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    db.query(ModelVersion).update({"is_active": False})

    class_dist = {str(k): int(v) for k, v in y_raw.value_counts().to_dict().items()}
    registered_versions: List[ModelVersion] = []

    for cand in trained_candidates:
        is_winner = cand["algorithm"] == best["algorithm"]
        version_id = f"ml-{cand['algorithm'][:5].lower()}-{uuid.uuid4().hex[:8]}"
        artifact_path = (artifacts_dir / f"{version_id}.joblib").resolve()
        joblib.dump(
            {
                "version_id": version_id,
                "algorithm": cand["algorithm"],
                "pipeline": cand["pipeline"],
                "label_encoder": label_encoder,
                "feature_columns": selected_features,
                "dataset_name": dataset_name,
            },
            artifact_path,
        )

        mv = ModelVersion(
            version_id=version_id,
            algorithm=cand["algorithm"],
            dataset_name=dataset_name,
            dataset_source=dataset_source,
            dataset_version=dataset_version,
            label_definition=", ".join(classes),
            feature_columns=selected_features,
            hyperparameters=cand["hyperparameters"],
            artifact_path=str(artifact_path),
            split_strategy=(
                f"Stratified 60/20/20 (Train={len(X_train)}, Val={len(X_val)}, Test={len(X_test)}; "
                f"deduped={prep_info.get('duplicates_removed', 0)}, train_test_overlap={overlap_train_test})"
            ),
            class_distribution=class_dist,
            is_active=is_winner,
        )
        db.add(mv)
        db.flush()

        tm = cand["test_metrics"]
        vm = cand["val_metrics"]
        extra_metrics = {
            "roc_curves": tm["roc_curves"],
            "pr_curves": tm["pr_curves"],
            "feature_importance": tm["feature_importance"],
            "training_time_seconds": cand["train_seconds"],
            "inference_time_ms": tm["inference_time_ms"],
            "inference_ms_per_sample": tm["inference_ms_per_sample"],
            "validation_metrics": {
                "sample_count": vm["sample_count"],
                "accuracy": vm["accuracy"],
                "precision_macro": vm["precision_macro"],
                "recall_macro": vm["recall_macro"],
                "f1_macro": vm["f1_macro"],
            },
            "selected_by": "validation_f1_macro",
            "is_selected_best": is_winner,
            "excluded_features": excluded_features,
            "excluded_rare_classes": excluded_rare_classes,
            "preprocessing": {
                "files_loaded": prep_info.get("files_loaded", []),
                "raw_rows_read": prep_info.get("raw_rows_read", len(X)),
                "duplicates_removed": prep_info.get("duplicates_removed", 0),
                "rows_after_dedup_and_cap": prep_info.get("rows_after_dedup_and_cap", len(X)),
                "train_samples": len(X_train),
                "val_samples": len(X_val),
                "test_samples": len(X_test),
                "train_val_overlap": overlap_train_val,
                "train_test_overlap": overlap_train_test,
                "scaling_applied": False,
                "imputer": "SimpleImputer(strategy='median') fit on train split only",
                "random_state": random_state,
            },
        }

        ev_row = ModelEvaluation(
            model_version_id=mv.id,
            dataset_name=dataset_name,
            sample_count=tm["sample_count"],
            accuracy=tm["accuracy"],
            precision_macro=tm["precision_macro"],
            recall_macro=tm["recall_macro"],
            f1_macro=tm["f1_macro"],
            false_positive_rate=tm["false_positive_rate"],
            confusion_matrix=tm["confusion_matrix"],
            per_class_metrics=tm["per_class_metrics"],
            extra_metrics=extra_metrics,
            notes=(
                f"Selected by Validation Macro F1 ({vm['f1_macro']:.4f}) and evaluated on held-out Test set "
                f"({tm['sample_count']} samples). Train time={cand['train_seconds']}s, Test inference={tm['inference_time_ms']}ms. "
                f"Network-flow classifier only; incompatible with host/authentication log schemas."
            ),
        )
        db.add(ev_row)
        registered_versions.append(mv)

    db.commit()
    for mv in registered_versions:
        db.refresh(mv)

    winner_mv = next(mv for mv in registered_versions if mv.is_active)
    return {
        "selected_model": winner_mv.version_id,
        "selected_algorithm": winner_mv.algorithm,
        "versions": [
            {
                "version_id": mv.version_id,
                "algorithm": mv.algorithm,
                "is_active": mv.is_active,
            }
            for mv in registered_versions
        ],
    }


def train_and_evaluate_model(
    db: Session,
    *,
    df: pd.DataFrame,
    label_column: str,
    dataset_name: str,
    dataset_source: str,
    dataset_version: str,
    label_definition: str,
    algorithm: str = "RandomForestClassifier",
    test_size: float = 0.25,
    random_state: int = 42,
    max_rows: Optional[int] = None,
) -> ModelVersion:
    """
    Train a single CSV dataframe cleanly through the stratified Train/Validation/Test pipeline.
    """
    work = df.copy()
    if " Fwd Header Length.1" in work.columns or "Fwd Header Length.1" in work.columns:
        dup_col = " Fwd Header Length.1" if " Fwd Header Length.1" in work.columns else "Fwd Header Length.1"
        work = work.drop(columns=[dup_col])
    work = work.rename(columns={col: canonicalize_feature_name(col) for col in work.columns})
    if work.columns.duplicated().any():
        work = work.loc[:, ~work.columns.duplicated()].copy()

    target_col = canonicalize_feature_name(label_column)
    if target_col not in work.columns:
        raise ValueError(f"Label column '{label_column}' not found in dataset.")

    feature_cols = [c for c in work.columns if c != target_col]
    for c in feature_cols:
        work[c] = pd.to_numeric(work[c], errors="coerce")
    work[feature_cols] = work[feature_cols].replace([np.inf, -np.inf], np.nan)
    work = work.dropna(subset=[target_col]).copy()
    work[target_col] = work[target_col].map(clean_attack_label)

    before = len(work)
    work = work.drop_duplicates().reset_index(drop=True)
    dups = before - len(work)

    X = work[feature_cols]
    y = work[target_col]
    if max_rows and max_rows > 0 and len(X) > max_rows:
        sp = StratifiedShuffleSplit(n_splits=1, train_size=max_rows, random_state=random_state)
        keep_idx, _ = next(sp.split(X, y))
        X = X.iloc[keep_idx].reset_index(drop=True)
        y = y.iloc[keep_idx].reset_index(drop=True)

    res = train_and_compare_cicids_models(
        db,
        X=X,
        y_raw=y,
        prep_info={
            "files_loaded": [dataset_name],
            "raw_rows_read": before,
            "duplicates_removed": dups,
            "rows_after_dedup_and_cap": len(X),
            "excluded_columns": {},
        },
        dataset_name=dataset_name,
        dataset_source=dataset_source,
        dataset_version=dataset_version,
        algorithms=[algorithm],
        random_state=random_state,
    )
    return db.query(ModelVersion).filter_by(version_id=res["selected_model"]).first()


def _predict_with_bundle(bundle: Dict[str, Any], row_dict: Dict[str, Any]) -> Dict[str, Any]:
    pipeline: Pipeline = bundle["pipeline"]
    label_encoder: LabelEncoder = bundle["label_encoder"]
    feature_cols: List[str] = bundle["feature_columns"]

    aligned = {col: row_dict.get(col, np.nan) for col in feature_cols}
    X_row = pd.DataFrame([aligned])[feature_cols].astype(float)
    pred_idx = int(pipeline.predict(X_row)[0])
    pred_label = str(label_encoder.inverse_transform([pred_idx])[0])
    proba = pipeline.predict_proba(X_row)[0]
    classes = list(label_encoder.classes_)
    confidence = float(np.max(proba))

    top_probs = sorted(
        [{"label": str(c), "probability": round(float(p), 4)} for c, p in zip(classes, proba)],
        key=lambda x: -x["probability"],
    )[:5]

    estimator = pipeline.named_steps.get("classifier")
    contributing_features: List[Dict[str, Any]] = []
    if hasattr(estimator, "feature_importances_"):
        for fname, imp in sorted(zip(feature_cols, estimator.feature_importances_), key=lambda x: -x[1])[:8]:
            val = aligned.get(fname)
            contributing_features.append(
                {
                    "feature": fname,
                    "importance": round(float(imp), 4),
                    "value": None if pd.isna(val) else round(float(val), 4),
                }
            )

    return {
        "applicable": True,
        "model_version": bundle["version_id"],
        "algorithm": bundle["algorithm"],
        "dataset_name": bundle["dataset_name"],
        "predicted_label": pred_label,
        "confidence": round(confidence, 4),
        "class_probabilities": top_probs,
        "contributing_features": contributing_features,
    }


def predict_flow_record(db: Session, raw_flow: Dict[str, Any]) -> Dict[str, Any]:
    active_model = (
        db.query(ModelVersion)
        .filter(ModelVersion.is_active.is_(True))
        .order_by(ModelVersion.created_at.desc())
        .first()
    )
    if not active_model:
        return {"applicable": False, "reason": "No trained ML model version is currently active."}

    canonical_row: Dict[str, Any] = {}
    for k, v in raw_flow.items():
        ck = canonicalize_feature_name(k)
        try:
            canonical_row[ck] = float(v)
        except (TypeError, ValueError):
            pass

    present_core = [c for c in CORE_FLOW_FEATURE_COLUMNS if c in canonical_row and not np.isnan(canonical_row[c])]
    if len(present_core) < 4:
        return {
            "applicable": False,
            "model_version": active_model.version_id,
            "reason": (
                f"Input lacks sufficient network-flow features (present core features: {present_core}). "
                f"Cannot apply flow classifier to incompatible schemas."
            ),
        }

    artifact_file = Path(active_model.artifact_path)
    if not artifact_file.exists():
        return {"applicable": False, "reason": "Trained model artifact missing on disk."}

    bundle = joblib.load(artifact_file)
    return _predict_with_bundle(bundle, canonical_row)


def predict_for_security_event(db: Session, ev: SecurityEvent) -> Dict[str, Any]:
    active_model = (
        db.query(ModelVersion)
        .filter(ModelVersion.is_active.is_(True))
        .order_by(ModelVersion.created_at.desc())
        .first()
    )
    if not active_model:
        return {
            "applicable": False,
            "reason": "No trained ML model version is currently registered.",
        }

    # Never feed authentication or host endpoint logs into a network-flow classifier
    if ev.event_category != "network" or ev.source_type in {"linux_auth", "windows_event"}:
        return {
            "applicable": False,
            "model_version": active_model.version_id,
            "unsupported_input_type": f"{ev.source_type}/{ev.event_category}",
            "reason": (
                f"Unsupported input type '{ev.source_type}/{ev.event_category}': "
                f"Model '{active_model.version_id}' is trained strictly on CIC-IDS2017 network-flow telemetry "
                f"and cannot classify authentication or host endpoint logs."
            ),
        }

    extra = (ev.normalized_event or {}).get("extra", {})
    candidate_flow: Dict[str, Any] = {}
    if ev.destination_port is not None:
        candidate_flow["destination_port"] = ev.destination_port
    for k, v in extra.items():
        candidate_flow[canonicalize_feature_name(k)] = v

    # Map aliases if stored under alternative names
    if "flow_bytes_per_sec" in candidate_flow and "flow_bytes_s" not in candidate_flow:
        candidate_flow["flow_bytes_s"] = candidate_flow["flow_bytes_per_sec"]
    if "flow_packets_per_sec" in candidate_flow and "flow_packets_s" not in candidate_flow:
        candidate_flow["flow_packets_s"] = candidate_flow["flow_packets_per_sec"]
    if "total_bwd_packets" in candidate_flow and "total_backward_packets" not in candidate_flow:
        candidate_flow["total_backward_packets"] = candidate_flow["total_bwd_packets"]
    if "total_length_fwd_packets" in candidate_flow and "total_length_of_fwd_packets" not in candidate_flow:
        candidate_flow["total_length_of_fwd_packets"] = candidate_flow["total_length_fwd_packets"]
    if "total_length_bwd_packets" in candidate_flow and "total_length_of_bwd_packets" not in candidate_flow:
        candidate_flow["total_length_of_bwd_packets"] = candidate_flow["total_length_bwd_packets"]

    required_core = ["destination_port", "flow_duration", "total_fwd_packets", "total_backward_packets"]
    missing_core = [c for c in required_core if candidate_flow.get(c) is None]
    if missing_core:
        return {
            "applicable": False,
            "model_version": active_model.version_id,
            "unsupported_input_type": f"{ev.source_type}/{ev.event_category}",
            "reason": (
                f"Network event '{ev.event_id}' lacks required CIC-IDS2017 flow statistics "
                f"(missing: {', '.join(missing_core)})."
            ),
        }

    result = predict_flow_record(db, candidate_flow)
    if result.get("applicable"):
        result["event_id"] = ev.event_id
        ev.ml_prediction = result
        db.commit()
    return result


def sample_cicids2017_flow_rows(filename: str, limit: int = 8) -> List[Dict[str, Any]]:
    files = list_cicids2017_files()
    match = next((f for f in files if f["filename"] == Path(filename).name), None)
    if not match:
        raise ValueError(f"CIC-IDS2017 file '{filename}' not found.")
    df = pd.read_csv(match["path"], nrows=2500, low_memory=False, encoding="latin-1")
    if " Fwd Header Length.1" in df.columns or "Fwd Header Length.1" in df.columns:
        dup_col = " Fwd Header Length.1" if " Fwd Header Length.1" in df.columns else "Fwd Header Length.1"
        df = df.drop(columns=[dup_col])
    df = df.rename(columns={c: canonicalize_feature_name(c) for c in df.columns})
    if df.columns.duplicated().any():
        df = df.loc[:, ~df.columns.duplicated()].copy()
    df["label"] = df["label"].map(clean_attack_label)

    # Pick a balanced mix of BENIGN and attack rows if both exist in sample window
    picked: List[pd.Series] = []
    attacks = df[df["label"] != "BENIGN"]
    benigns = df[df["label"] == "BENIGN"]
    for _, row in attacks.head(max(1, limit // 2)).iterrows():
        picked.append(row)
    for _, row in benigns.head(limit - len(picked)).iterrows():
        picked.append(row)

    out: List[Dict[str, Any]] = []
    for idx, row in enumerate(picked):
        actual_label = str(row["label"])
        features = {}
        for k, v in row.drop(labels=["label"]).items():
            try:
                fv = float(v)
                features[k] = None if (np.isnan(fv) or np.isinf(fv)) else round(fv, 4)
            except (TypeError, ValueError):
                pass
        out.append({"row_index": idx, "actual_label": actual_label, "features": features})
    return out
