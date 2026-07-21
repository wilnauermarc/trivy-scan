import shutil
from datetime import UTC, datetime
from pathlib import Path

from app.config import Settings, get_settings
from app.logging_config import get_logger
from app.models.scan_job import ScanJob, ScanStatus

logger = get_logger(__name__)

JOB_FILENAME = "job.json"


class JobStore:
    """Persistiert Scan-Metadaten als job.json pro Scan-Verzeichnis."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._root = self._settings.storage_path.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def get_scan_dir(self, scan_id: str) -> Path:
        return self._root / scan_id

    def _job_path(self, scan_id: str) -> Path:
        return self.get_scan_dir(scan_id) / JOB_FILENAME

    def _write(self, job: ScanJob) -> ScanJob:
        path = self._job_path(job.scan_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(job.model_dump_json(indent=2), encoding="utf-8")
        return job

    def create(self, scan_id: str, download_url: str, project_path: str | None = None) -> ScanJob:
        job = ScanJob(
            scan_id=scan_id,
            download_url=download_url,
            project_path=project_path,
            status=ScanStatus.QUEUED,
            created_at=datetime.now(UTC),
        )
        self._write(job)
        logger.info("Scan job stored", extra={"scan_id": scan_id, "project_path": project_path})
        return job

    def get(self, scan_id: str) -> ScanJob | None:
        path = self._job_path(scan_id)
        if not path.exists():
            return None
        return ScanJob.model_validate_json(path.read_text(encoding="utf-8"))

    def list_all(self) -> list[ScanJob]:
        if not self._root.exists():
            return []

        jobs: list[ScanJob] = []
        for scan_dir in self._root.iterdir():
            if not scan_dir.is_dir():
                continue
            job_path = scan_dir / JOB_FILENAME
            if job_path.exists():
                jobs.append(ScanJob.model_validate_json(job_path.read_text(encoding="utf-8")))

        return sorted(jobs, key=lambda job: job.created_at, reverse=True)

    def update_status(
        self,
        scan_id: str,
        status: ScanStatus,
        *,
        error_message: str | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
    ) -> ScanJob | None:
        job = self.get(scan_id)
        if job is None:
            return None

        job.status = status
        if error_message is not None:
            job.error_message = error_message
        if started_at is not None:
            job.started_at = started_at
        if finished_at is not None:
            job.finished_at = finished_at

        return self._write(job)

    def mark_running(self, scan_id: str) -> ScanJob | None:
        return self.update_status(
            scan_id,
            ScanStatus.RUNNING,
            started_at=datetime.now(UTC),
        )

    def mark_finished(self, scan_id: str) -> ScanJob | None:
        return self.update_status(
            scan_id,
            ScanStatus.FINISHED,
            finished_at=datetime.now(UTC),
        )

    def mark_failed(self, scan_id: str, error_message: str) -> ScanJob | None:
        return self.update_status(
            scan_id,
            ScanStatus.FAILED,
            error_message=error_message,
            finished_at=datetime.now(UTC),
        )

    def delete(self, scan_id: str) -> bool:
        scan_dir = self.get_scan_dir(scan_id)
        if not scan_dir.exists():
            return False
        shutil.rmtree(scan_dir)
        logger.info("Deleted scan directory", extra={"scan_id": scan_id})
        return True

    def exists(self, scan_id: str) -> bool:
        return self._job_path(scan_id).exists()
