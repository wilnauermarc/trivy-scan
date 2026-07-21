from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Trivy Scan API"
    api_prefix: str = "/api/v1"
    storage_path: Path = Path("./data/scans")
    data_mount_path: Path = Path("./data")
    docker_scan_volume: str | None = None
    host_data_mount_path: Path | None = None
    download_max_bytes: int = 2 * 1024 * 1024 * 1024  # 2 GB
    download_timeout_seconds: int = 3600  # 60 minutes
    download_chunk_timeout_seconds: int = 600  # timeout for each chunk (10 minutes)
    trivy_image: str = "aquasec/trivy:latest"
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
