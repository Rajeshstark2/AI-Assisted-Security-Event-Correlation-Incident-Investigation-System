import io
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.concurrency import run_in_threadpool
import pandas as pd
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import ModelEvaluation, ModelVersion
from app.services.ml.ml_service import (
    CORE_FLOW_FEATURE_COLUMNS,
    list_cicids2017_files,
    load_cicids2017_chunked,
    predict_flow_record,
    sample_cicids2017_flow_rows,
    train_and_compare_cicids_models,
    train_and_evaluate_model,
)

router = APIRouter(prefix="/api/ml", tags=["ml"])


class CicidsTrainRequest(BaseModel):
    filenames: Optional[List[str]] = None  # None = all CSVs in MachineLearningCVE
    algorithms: List[str] = ["RandomForestClassifier", "ExtraTreesClassifier"]
    max_per_class: Optional[int] = 15000
    random_state: int = 42


class LocalTrainRequest(BaseModel):
    filename: str
    dataset_name: str = "CIC-IDS2017"
    dataset_source: str = "Canadian Institute for Cybersecurity (UNB)"
    dataset_version: str = "2017"
    label_column: str = "Label"
    algorithm: str = "RandomForestClassifier"
    max_rows: Optional[int] = 50000


class FlowPredictRequest(BaseModel):
    features: Dict[str, Any]


@router.get("/local-datasets")
def list_local_datasets():
    return {"datasets": list_cicids2017_files()}


@router.get("/models")
def list_models(db: Session = Depends(get_db)):
    versions = db.query(ModelVersion).order_by(ModelVersion.created_at.desc()).all()
    results = []
    for mv in versions:
        eval_row = (
            db.query(ModelEvaluation)
            .filter_by(model_version_id=mv.id)
            .order_by(ModelEvaluation.evaluated_at.desc())
            .first()
        )
        results.append(
            {
                "version_id": mv.version_id,
                "algorithm": mv.algorithm,
                "dataset_name": mv.dataset_name,
                "dataset_source": mv.dataset_source,
                "dataset_version": mv.dataset_version,
                "label_definition": mv.label_definition,
                "feature_columns": mv.feature_columns,
                "hyperparameters": mv.hyperparameters,
                "split_strategy": mv.split_strategy,
                "class_distribution": mv.class_distribution,
                "is_active": mv.is_active,
                "created_at": mv.created_at.isoformat(),
                "evaluation": {
                    "sample_count": eval_row.sample_count,
                    "accuracy": eval_row.accuracy,
                    "precision_macro": eval_row.precision_macro,
                    "recall_macro": eval_row.recall_macro,
                    "f1_macro": eval_row.f1_macro,
                    "false_positive_rate": eval_row.false_positive_rate,
                    "confusion_matrix": eval_row.confusion_matrix,
                    "per_class_metrics": eval_row.per_class_metrics,
                    "extra_metrics": eval_row.extra_metrics or {},
                    "notes": eval_row.notes,
                    "evaluated_at": eval_row.evaluated_at.isoformat(),
                }
                if eval_row
                else None,
            }
        )
    return {
        "required_flow_features": CORE_FLOW_FEATURE_COLUMNS,
        "models": results,
    }


def _execute_cicids_training(db: Session, body: CicidsTrainRequest) -> Dict[str, Any]:
    available = {f["filename"]: Path(f["path"]) for f in list_cicids2017_files()}
    if not available:
        raise ValueError("No CIC-IDS2017 CSV files found in MachineLearningCVE directory.")

    if body.filenames:
        selected_paths = []
        for fn in body.filenames:
            safe = Path(fn).name
            if safe not in available:
                raise ValueError(f"Requested dataset file '{safe}' not found.")
            selected_paths.append(available[safe])
        ds_label = f"CIC-IDS2017 ({len(selected_paths)} file(s))"
    else:
        selected_paths = [available[k] for k in sorted(available.keys())]
        ds_label = f"CIC-IDS2017 Full Multi-File ({len(selected_paths)} CSVs)"

    X, y, prep_info = load_cicids2017_chunked(
        selected_paths,
        chunksize=50_000,
        max_per_class=body.max_per_class,
        random_state=body.random_state,
    )
    return train_and_compare_cicids_models(
        db,
        X=X,
        y_raw=y,
        prep_info=prep_info,
        dataset_name=ds_label,
        dataset_source="Canadian Institute for Cybersecurity (University of New Brunswick) — MachineLearningCVE",
        dataset_version="CIC-IDS2017",
        algorithms=body.algorithms,
        random_state=body.random_state,
    )


@router.post("/train-cicids2017")
async def train_cicids2017(body: CicidsTrainRequest, db: Session = Depends(get_db)):
    try:
        return await run_in_threadpool(_execute_cicids_training, db, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/train-local")
async def train_from_local_dataset(body: LocalTrainRequest, db: Session = Depends(get_db)):
    available = {f["filename"]: Path(f["path"]) for f in list_cicids2017_files()}
    safe_name = Path(body.filename).name
    if safe_name not in available:
        raise HTTPException(status_code=404, detail=f"Dataset '{safe_name}' not found.")
    try:
        def _run():
            X, y, prep_info = load_cicids2017_chunked(
                [available[safe_name]],
                chunksize=50_000,
                max_per_class=body.max_rows if body.max_rows and body.max_rows > 0 else None,
            )
            return train_and_compare_cicids_models(
                db,
                X=X,
                y_raw=y,
                prep_info=prep_info,
                dataset_name=f"{body.dataset_name} ({safe_name})",
                dataset_source=body.dataset_source,
                dataset_version=body.dataset_version,
                algorithms=[body.algorithm],
            )
        res = await run_in_threadpool(_run)
        return {"version_id": res["selected_model"], "algorithm": res["selected_algorithm"], "dataset_name": safe_name}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/train-csv")
async def train_from_csv(
    file: UploadFile = File(...),
    dataset_name: str = Form(...),
    dataset_source: str = Form("User Imported CSV"),
    dataset_version: str = Form("1.0"),
    label_column: str = Form("Label"),
    label_definition: str = Form("Network flow traffic class label"),
    algorithm: str = Form("RandomForestClassifier"),
    max_rows: Optional[int] = Form(50000),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=400,
            detail=f"CSV exceeds maximum allowed upload size of {settings.max_upload_bytes} bytes",
        )
    try:
        df = pd.read_csv(io.BytesIO(raw_bytes), low_memory=False, encoding="latin-1")
        mv = await run_in_threadpool(
            train_and_evaluate_model,
            db,
            df=df,
            label_column=label_column,
            dataset_name=dataset_name,
            dataset_source=dataset_source,
            dataset_version=dataset_version,
            label_definition=label_definition,
            algorithm=algorithm,
            max_rows=max_rows,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"version_id": mv.version_id, "algorithm": mv.algorithm, "dataset_name": mv.dataset_name}


@router.get("/sample-flows/{filename}")
def get_sample_flow_rows(filename: str, limit: int = Query(6, ge=1, le=20)):
    try:
        return {"filename": filename, "samples": sample_cicids2017_flow_rows(filename, limit=limit)}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/predict-flow")
def predict_live_flow(body: FlowPredictRequest, db: Session = Depends(get_db)):
    return predict_flow_record(db, body.features)
