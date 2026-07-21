from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from app.models.scan_job import ScanStatus


class CreateScanRequest(BaseModel):
    download_url: HttpUrl = Field(..., alias="downloadUrl")
    project_path: str | None = Field(None, alias="projectPath")

    model_config = ConfigDict(populate_by_name=True)


class ScanResponse(BaseModel):
    scan_id: str = Field(..., alias="scanId")
    status: ScanStatus

    model_config = ConfigDict(populate_by_name=True, use_enum_values=True)


class ScanListItem(BaseModel):
    scan_id: str = Field(..., alias="scanId")
    status: ScanStatus
    download_url: str = Field(..., alias="downloadUrl")
    created_at: datetime = Field(..., alias="createdAt")
    started_at: datetime | None = Field(None, alias="startedAt")
    finished_at: datetime | None = Field(None, alias="finishedAt")
    error_message: str | None = Field(None, alias="errorMessage")

    model_config = ConfigDict(populate_by_name=True, from_attributes=True, use_enum_values=True)
