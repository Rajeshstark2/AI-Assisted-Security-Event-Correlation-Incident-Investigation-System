from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.analytics import router as analytics_router
from app.api.routes.assistant import router as assistant_router
from app.api.routes.correlations import router as correlations_router
from app.api.routes.detections import router as detections_router
from app.api.routes.events import router as events_router
from app.api.routes.health import router as health_router
from app.api.routes.incidents import router as incidents_router
from app.api.routes.iocs import router as iocs_router
from app.api.routes.mitre import router as mitre_router
from app.api.routes.ml import router as ml_router
from app.api.routes.reports import router as reports_router
from app.api.routes.settings import router as settings_router
from app.api.routes.sources import router as sources_router
from app.core.config import get_settings
from app.database.session import SessionLocal
from app.services.reference_seed import ensure_reference_data


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    settings.resolve_path(settings.data_dir).mkdir(parents=True, exist_ok=True)
    settings.resolve_path(settings.reports_dir).mkdir(parents=True, exist_ok=True)
    settings.resolve_path(settings.ml_artifacts_dir).mkdir(parents=True, exist_ok=True)
    db = SessionLocal()
    try:
        ensure_reference_data(db)
    except Exception:
        pass
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Cybersecurity research system for multi-source event normalization, rule & ML detection, correlation, and evidence-grounded investigation.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    for r in (
        health_router,
        sources_router,
        events_router,
        detections_router,
        correlations_router,
        incidents_router,
        iocs_router,
        mitre_router,
        ml_router,
        assistant_router,
        reports_router,
        analytics_router,
        settings_router,
    ):
        app.include_router(r)

    return app


app = create_app()
