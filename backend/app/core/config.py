from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AI-Assisted Security Event Correlation & Incident Investigation System"
    app_env: str = "development"
    debug: bool = False

    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    database_url: str = Field(
        default="postgresql+psycopg://secinvest:secinvest_dev@localhost:5432/secinvest"
    )

    data_dir: str = "./data"
    reports_dir: str = "./reports"
    ml_artifacts_dir: str = "./ml/artifacts"
    max_upload_bytes: int = 314_572_800

    brute_force_threshold: int = 5
    brute_force_window_seconds: int = 300
    correlation_window_seconds: int = 1800

    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def resolve_path(self, configured: str) -> Path:
        p = Path(configured)
        if not p.is_absolute():
            p = (ROOT_DIR / p).resolve()
        return p


@lru_cache
def get_settings() -> Settings:
    return Settings()
