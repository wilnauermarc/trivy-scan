import io
import tarfile
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.config import Settings
from app.models.scan_job import ScanStatus
from app.services.download_service import DownloadError, DownloadService
from app.services.scan_service import ScanNotFoundError, ScanNotReadyError, ScanService
from app.services.trivy_service import TrivyError, TrivyService
from app.storage.file_storage import FileStorage, SBOM_REPORT, VULNERABILITIES_REPORT
from app.storage.job_store import JobStore


def _mock_httpx_client(
    *,
    status_code: int = 200,
    chunks: list[bytes] | None = None,
    content_length: str | None = None,
):
    chunks = chunks or [b"archive-data"]

    response = MagicMock()
    response.status_code = status_code
    response.reason_phrase = "OK" if status_code < 400 else "Error"
    response.headers = {"content-length": content_length} if content_length else {}

    async def aiter_bytes(chunk_size: int = 65536):
        for chunk in chunks:
            yield chunk

    response.aiter_bytes = aiter_bytes

    @asynccontextmanager
    async def stream(method: str, url: str):
        yield response

    client = AsyncMock()
    client.stream = stream
    client.__aenter__.return_value = client
    client.__aexit__.return_value = None

    @asynccontextmanager
    async def async_client_factory(*args, **kwargs):
        yield client

    return async_client_factory


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        storage_path=tmp_path / "scans",
        download_max_bytes=1024,
        download_timeout_seconds=5,
    )


@pytest.fixture
def job_store(settings: Settings) -> JobStore:
    return JobStore(settings=settings)


@pytest.fixture
def file_storage(settings: Settings) -> FileStorage:
    return FileStorage(settings=settings)


def _make_tar_bytes(content: str = "print('hello')") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        data = content.encode()
        info = tarfile.TarInfo(name="main.py")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class TestDownloadService:
    @pytest.mark.asyncio
    async def test_download_success(self, settings: Settings, tmp_path: Path) -> None:
        with patch(
            "app.services.download_service.httpx.AsyncClient",
            side_effect=_mock_httpx_client(),
        ):
            service = DownloadService(settings=settings)
            destination = tmp_path / "archive.tar"
            await service.download_to_file("https://example.com/project.tar", destination)

        assert destination.read_bytes() == b"archive-data"

    @pytest.mark.asyncio
    async def test_download_http_error(self, settings: Settings, tmp_path: Path) -> None:
        with patch(
            "app.services.download_service.httpx.AsyncClient",
            side_effect=_mock_httpx_client(status_code=404),
        ):
            service = DownloadService(settings=settings)

            with pytest.raises(DownloadError, match="HTTP 404"):
                await service.download_to_file(
                    "https://example.com/missing.tar",
                    tmp_path / "archive.tar",
                )

    @pytest.mark.asyncio
    async def test_download_size_limit(self, settings: Settings, tmp_path: Path) -> None:
        with patch(
            "app.services.download_service.httpx.AsyncClient",
            side_effect=_mock_httpx_client(chunks=[b"x" * 2048]),
        ):
            service = DownloadService(settings=settings)

            with pytest.raises(DownloadError, match="exceeded size limit"):
                await service.download_to_file(
                    "https://example.com/large.tar",
                    tmp_path / "archive.tar",
                )


class TestFileStorage:
    def test_prepare_and_extract(self, file_storage: FileStorage, tmp_path: Path) -> None:
        scan_id = "abc123"
        workspace, reports = file_storage.prepare_scan_dirs(scan_id)
        archive = file_storage.get_archive_path(scan_id)
        archive.write_bytes(_make_tar_bytes())

        file_storage.extract_archive(archive, workspace)

        assert (workspace / "main.py").exists()
        assert reports.exists()

    def test_delete_scan(self, file_storage: FileStorage) -> None:
        scan_id = "delete-me"
        file_storage.prepare_scan_dirs(scan_id)
        assert file_storage.scan_exists(scan_id)

        file_storage.delete_scan(scan_id)

        assert not file_storage.scan_exists(scan_id)


class TestJobStore:
    def test_create_and_update(self, job_store: JobStore) -> None:
        job = job_store.create("scan-1", "https://example.com/a.tar")
        assert job.status == ScanStatus.QUEUED

        running = job_store.mark_running("scan-1")
        assert running is not None
        assert running.status == ScanStatus.RUNNING
        assert running.started_at is not None

        finished = job_store.mark_finished("scan-1")
        assert finished is not None
        assert finished.status == ScanStatus.FINISHED
        assert finished.finished_at is not None

    def test_persists_to_disk(self, job_store: JobStore, settings: Settings) -> None:
        job_store.create("scan-2", "https://example.com/b.tar")
        job_path = settings.storage_path / "scan-2" / "job.json"
        assert job_path.exists()

        reloaded = job_store.get("scan-2")
        assert reloaded is not None
        assert reloaded.download_url == "https://example.com/b.tar"


class TestTrivyService:
    def test_resolve_mount_named_volume(self, settings: Settings, tmp_path: Path) -> None:
        settings = settings.model_copy(
            update={
                "storage_path": tmp_path / "data" / "scans",
                "data_mount_path": tmp_path / "data",
                "docker_scan_volume": "trivy-scan-api_scan-data",
            }
        )
        workspace = settings.storage_path / "abc123" / "workspace"
        service = TrivyService(settings=settings)
        mount = service._resolve_mount(workspace)

        assert mount.volumes == {"trivy-scan-api_scan-data": {"bind": "/data", "mode": "rw"}}
        assert mount.workspace == "/data/scans/abc123/workspace"
        assert mount.reports_dir == "/data/scans/abc123/workspace/reports"

    def test_scan_vulnerabilities_success(self, tmp_path: Path, settings: Settings) -> None:
        workspace = tmp_path / "workspace"
        reports = workspace / "reports"
        workspace.mkdir()
        reports.mkdir()
        (reports / VULNERABILITIES_REPORT).write_text("{}")

        mock_client = MagicMock()
        mock_client.containers.run.return_value = b""

        service = TrivyService(settings=settings, docker_client=mock_client)
        result = service.scan_vulnerabilities(workspace, workspace, "scan-1")

        assert result.name == VULNERABILITIES_REPORT
        mock_client.containers.run.assert_called_once()

    def test_scan_vulnerabilities_missing_report(self, tmp_path: Path, settings: Settings) -> None:
        workspace = tmp_path / "workspace"
        workspace.mkdir()

        mock_client = MagicMock()
        mock_client.containers.run.return_value = b""

        service = TrivyService(settings=settings, docker_client=mock_client)

        with pytest.raises(TrivyError, match="Vulnerability report was not created"):
            service.scan_vulnerabilities(workspace, workspace, "scan-1")

    def test_generate_sbom_success(self, tmp_path: Path, settings: Settings) -> None:
        workspace = tmp_path / "workspace"
        reports = workspace / "reports"
        workspace.mkdir()
        reports.mkdir()
        (reports / SBOM_REPORT).write_text("{}")

        mock_client = MagicMock()
        mock_client.containers.run.return_value = b""

        service = TrivyService(settings=settings, docker_client=mock_client)
        result = service.generate_sbom(workspace, workspace, "scan-1")

        assert result.name == SBOM_REPORT


class TestScanService:
    def test_create_and_get_scan(
        self,
        job_store: JobStore,
        file_storage: FileStorage,
    ) -> None:
        service = ScanService(job_store=job_store, file_storage=file_storage)
        created = service.create_scan("https://example.com/project.tar")

        assert created.status == ScanStatus.QUEUED
        assert len(created.scan_id) == 12

        fetched = service.get_scan(created.scan_id)
        assert fetched.scan_id == created.scan_id

    def test_get_scan_not_found(self, job_store: JobStore) -> None:
        service = ScanService(job_store=job_store)

        with pytest.raises(ScanNotFoundError):
            service.get_scan("missing")

    def test_report_not_ready(
        self,
        job_store: JobStore,
        file_storage: FileStorage,
    ) -> None:
        service = ScanService(job_store=job_store, file_storage=file_storage)
        created = service.create_scan("https://example.com/project.tar")

        with pytest.raises(ScanNotReadyError):
            service.get_report_path(created.scan_id)

    @pytest.mark.asyncio
    async def test_execute_scan_success(
        self,
        job_store: JobStore,
        file_storage: FileStorage,
    ) -> None:
        mock_download = MagicMock()
        mock_download.download_to_file = AsyncMock()

        mock_trivy = MagicMock()

        def fake_vuln(project_root: Path, workspace: Path, scan_id: str) -> Path:
            path = file_storage.get_vulnerabilities_report(scan_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{"Results": []}')
            return path

        def fake_sbom(project_root: Path, workspace: Path, scan_id: str) -> Path:
            path = file_storage.get_sbom_report(scan_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{"bomFormat": "CycloneDX"}')
            return path

        mock_trivy.scan_vulnerabilities.side_effect = fake_vuln
        mock_trivy.generate_sbom.side_effect = fake_sbom

        service = ScanService(
            job_store=job_store,
            file_storage=file_storage,
            download_service=mock_download,
            trivy_service=mock_trivy,
        )

        created = service.create_scan("https://example.com/project.tar")
        archive = file_storage.get_archive_path(created.scan_id)
        archive.write_bytes(_make_tar_bytes())

        async def fake_download(url: str, destination: Path) -> None:
            destination.write_bytes(archive.read_bytes())

        mock_download.download_to_file.side_effect = fake_download

        await service.execute_scan(created.scan_id)

        job = service.get_scan(created.scan_id)
        assert job.status == ScanStatus.FINISHED
        assert service.get_report_path(created.scan_id).exists()
        assert service.get_sbom_path(created.scan_id).exists()

    @pytest.mark.asyncio
    async def test_execute_scan_download_failure(
        self,
        job_store: JobStore,
        file_storage: FileStorage,
    ) -> None:
        mock_download = MagicMock()
        mock_download.download_to_file = AsyncMock(side_effect=DownloadError("network down"))

        service = ScanService(
            job_store=job_store,
            file_storage=file_storage,
            download_service=mock_download,
            trivy_service=MagicMock(),
        )

        created = service.create_scan("https://example.com/project.tar")
        await service.execute_scan(created.scan_id)

        job = service.get_scan(created.scan_id)
        assert job.status == ScanStatus.FAILED

        stored = job_store.get(created.scan_id)
        assert stored is not None
        assert stored.error_message == "network down"
