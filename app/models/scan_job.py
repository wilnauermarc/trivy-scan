import enum
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"


class ScanJob(BaseModel):
    scan_id: str
    download_url: str
    project_path: str | None = None
    status: ScanStatus = ScanStatus.QUEUED
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error_message: str | None = None

    model_config = ConfigDict(use_enum_values=True)
