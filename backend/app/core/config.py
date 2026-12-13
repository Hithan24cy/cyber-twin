from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "CYBER TWIN"
    APP_ENV: str = "development"
    SECRET_KEY: str = "dev-only-cyber-twin-secret-key-change-in-production-9f4e2a1c"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 720
    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'backend' / 'cyber_twin.db').as_posix()}"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    DEMO_ADMIN_EMAIL: str = "admin@cybertwin.dev"
    DEMO_ADMIN_PASSWORD: str = "CyberTwin!Demo2026"
    SEED_DEMO_DATA: bool = True

    @property
    def cors_origins_list(self) -> List[str]:
        return [item.strip() for item in self.CORS_ORIGINS.split(",") if item.strip()]

    @property
    def reports_dir(self) -> Path:
        path = BASE_DIR / "reports"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def ml_models_dir(self) -> Path:
        path = BASE_DIR / "ml" / "models"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def ml_datasets_dir(self) -> Path:
        path = BASE_DIR / "ml" / "datasets"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def ml_evaluation_dir(self) -> Path:
        path = BASE_DIR / "ml" / "evaluation"
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    return Settings()
