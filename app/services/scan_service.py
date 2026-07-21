import asyncio
import secrets
from pathlib import Path

from app.logging_config import get_logger
from app.models.scan_job import ScanJob, ScanStatus
from app.models.schemas import ScanListItem, ScanResponse
from app.services.download_service import DownloadError, DownloadService
from app.services.trivy_service import TrivyError, TrivyService
from app.storage.file_storage import FileStorage
from app.storage.job_store import JobStore

logger = get_logger(__name__)


class ScanNotFoundError(Exception):
    pass


class ScanNotReadyError(Exception):
    pass


class ScanService:
    def __init__(
        self,
        job_store: JobStore | None = None,
        file_storage: FileStorage | None = None,
        download_service: DownloadService | None = None,
        trivy_service: TrivyService | None = None,
    ) -> None:
        self._jobs = job_store or JobStore()
        self._storage = file_storage or FileStorage()
        self._download = download_service or DownloadService()
        self._trivy = trivy_service or TrivyService()

    @staticmethod
    def generate_scan_id() -> str:
        return secrets.token_hex(6)

    def create_scan(self, download_url: str, project_path: str | None = None) -> ScanResponse:
        scan_id = self.generate_scan_id()
        job = self._jobs.create(scan_id=scan_id, download_url=download_url, project_path=project_path)
        self._storage.prepare_scan_dirs(scan_id)
        logger.info("Scan job created", extra={"scan_id": scan_id, "project_path": project_path})
        return ScanResponse(scan_id=job.scan_id, status=job.status)

    def get_scan(self, scan_id: str) -> ScanResponse:
        job = self._jobs.get(scan_id)
        if job is None:
            raise ScanNotFoundError(f"Scan {scan_id} not found")
        return ScanResponse(scan_id=job.scan_id, status=job.status)

    def list_scans(self) -> list[ScanListItem]:
        return [ScanListItem.model_validate(job) for job in self._jobs.list_all()]

    def delete_scan(self, scan_id: str) -> None:
        if not self._jobs.delete(scan_id):
            raise ScanNotFoundError(f"Scan {scan_id} not found")
        logger.info("Scan deleted", extra={"scan_id": scan_id})

    def get_report_path(self, scan_id: str) -> Path:
        job = self._get_job_or_raise(scan_id)
        if job.status != ScanStatus.FINISHED:
            raise ScanNotReadyError(f"Scan {scan_id} is not finished (status: {job.status})")
        path = self._storage.get_vulnerabilities_report(scan_id)
        if not path.exists():
            raise ScanNotFoundError(f"Vulnerability report for scan {scan_id} not found")
        return path

    def get_sbom_path(self, scan_id: str) -> Path:
        job = self._get_job_or_raise(scan_id)
        if job.status != ScanStatus.FINISHED:
            raise ScanNotReadyError(f"Scan {scan_id} is not finished (status: {job.status})")
        path = self._storage.get_sbom_report(scan_id)
        if not path.exists():
            raise ScanNotFoundError(f"SBOM for scan {scan_id} not found")
        return path

    def _get_job_or_raise(self, scan_id: str) -> ScanJob:
        job = self._jobs.get(scan_id)
        if job is None:
            raise ScanNotFoundError(f"Scan {scan_id} not found")
        return job

    async def execute_scan(self, scan_id: str) -> None:
        job = self._jobs.get(scan_id)
        if job is None:
            logger.error("Scan job not found for execution", extra={"scan_id": scan_id})
            return

        download_url = job.download_url
        self._jobs.mark_running(scan_id)

        workspace, _reports = self._storage.prepare_scan_dirs(scan_id)
        archive_path = self._storage.get_archive_path(scan_id)

        try:
            await self._download.download_to_file(download_url, archive_path)
            await asyncio.to_thread(self._storage.extract_archive, archive_path, workspace)
            
            # Get the actual project root using provided project_path or workspace
            project_root = await asyncio.to_thread(
                self._storage.get_project_root, 
                workspace,
                job.project_path
            )
            logger.info("Using project root for scan", extra={"scan_id": scan_id, "project_root": str(project_root), "project_path": job.project_path})
            
            await asyncio.to_thread(self._trivy.scan_vulnerabilities, project_root, workspace, scan_id)
            await asyncio.to_thread(self._trivy.generate_sbom, project_root, workspace, scan_id)
            self._jobs.mark_finished(scan_id)
            logger.info("Scan completed successfully", extra={"scan_id": scan_id})

        except (DownloadError, TrivyError, OSError, ValueError) as exc:
            error_message = str(exc)
            logger.exception("Scan failed", extra={"scan_id": scan_id, "error": error_message})
            self._jobs.mark_failed(scan_id, error_message)
