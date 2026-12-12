"""Runtime configuration loaded strictly from environment variables."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings with safe development defaults and no hardcoded secrets."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    environment: str = "development"
    api_prefix: str = "/api/v1"
    application_database_url: str = Field(
        default="postgresql+psycopg://assay_app:assay_app_dev@localhost:55432/assay_app"
    )
    transaction_readonly_database_url: str = Field(
        default="postgresql+psycopg://assay_ro:assay_ro_dev@localhost:55433/assay_txn"
    )
    redis_url: str = "redis://localhost:6379/0"
    llm_provider_api_key: str = ""
    llm_provider_base_url: str = ""
    llm_provider_model: str = ""
    trace_provider_api_key: str = ""
    artifact_signing_key_reference: str = "local-dev-key"
    external_signer_key_b64: str = ""
    artifact_verification_public_key_b64: str = ""
    artifact_storage_dir: str = "assay_artifacts"
    evaluator_labels_dir: str = "assay_eval_labels"
    inline_worker_execution: bool = False
    worker_lease_seconds: int = 120
    worker_poll_interval_seconds: float = 0.5
    session_secret: str = "dev-only-change-in-prod"
    cors_origins: list[str] = ["http://localhost:5173"]


@lru_cache
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
