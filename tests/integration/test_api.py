from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import create_app
from app.models.scan_job import ScanStatus
from app.services.auth_service import APIKeyManager
from app.services.scan_service import ScanService
from app.storage.file_storage import SBOM_REPORT, VULNERABILITIES_REPORT
from app.storage.job_store import JobStore


@pytest.fixture
def test_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    settings = Settings(storage_path=tmp_path / "scans")
    monkeypatch.setenv("STORAGE_PATH", str(settings.storage_path))
    get_settings.cache_clear()
    return settings


@pytest.fixture
def client(test_settings: Settings) -> TestClient:
    app = create_app()
    worker = MagicMock()

    def _submit(coro):
        coro.close()

    worker.submit = MagicMock(side_effect=_submit)
    worker.shutdown = AsyncMock()

    with TestClient(app) as test_client:
        test_client.app.state.scan_worker = worker
        yield test_client

    get_settings.cache_clear()


@pytest.fixture
def test_api_key(client: TestClient) -> str:
    """Generate a test API key."""
    api_key_manager: APIKeyManager = client.app.state.api_key_manager
    return api_key_manager.generate_key("test_client")


class TestScanApi:
    def test_health(self, client: TestClient) -> None:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}

    def test_create_scan_without_api_key(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/project.tar.gz"},
        )
        assert response.status_code == 401
        assert "Missing API key" in response.json()["detail"]

    def test_create_scan_with_invalid_api_key(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/project.tar.gz"},
            headers={"X-API-Key": "invalid_key"},
        )
        assert response.status_code == 401
        assert "Invalid API key" in response.json()["detail"]

    def test_create_scan(self, client: TestClient, test_api_key: str) -> None:
        with patch.object(ScanService, "execute_scan", new_callable=AsyncMock):
            response = client.post(
                "/api/v1/scans",
                json={"downloadUrl": "https://example.com/project.tar.gz"},
                headers={"X-API-Key": test_api_key},
            )

        assert response.status_code == 202
        body = response.json()
        assert body["status"] == ScanStatus.QUEUED.value
        assert len(body["scanId"]) == 12
        client.app.state.scan_worker.submit.assert_called_once()

    def test_get_scan(self, client: TestClient, test_api_key: str) -> None:
        create = client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/project.tar.gz"},
            headers={"X-API-Key": test_api_key},
        )
        scan_id = create.json()["scanId"]

        response = client.get(
            f"/api/v1/scans/{scan_id}",
            headers={"X-API-Key": test_api_key},
        )
        assert response.status_code == 200
        assert response.json()["scanId"] == scan_id

    def test_get_scan_not_found(self, client: TestClient, test_api_key: str) -> None:
        response = client.get(
            "/api/v1/scans/does-not-exist",
            headers={"X-API-Key": test_api_key},
        )
        assert response.status_code == 404

    def test_list_scans(self, client: TestClient, test_api_key: str) -> None:
        client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/a.tar"},
            headers={"X-API-Key": test_api_key},
        )
        client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/b.tar"},
            headers={"X-API-Key": test_api_key},
        )

        response = client.get(
            "/api/v1/scans",
            headers={"X-API-Key": test_api_key},
        )
        assert response.status_code == 200
        assert len(response.json()) == 2

    def test_get_report_when_not_finished(
        self, client: TestClient, test_api_key: str
    ) -> None:
        create = client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/project.tar.gz"},
            headers={"X-API-Key": test_api_key},
        )
        scan_id = create.json()["scanId"]

        response = client.get(
            f"/api/v1/scans/{scan_id}/report",
            headers={"X-API-Key": test_api_key},
        )
        assert response.status_code == 409

    def test_get_report_and_sbom_when_finished(
        self,
        client: TestClient,
        test_settings: Settings,
        test_api_key: str,
    ) -> None:
        create = client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/project.tar.gz"},
            headers={"X-API-Key": test_api_key},
        )
        scan_id = create.json()["scanId"]

        reports_dir = test_settings.storage_path / scan_id / "workspace" / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        (reports_dir / VULNERABILITIES_REPORT).write_text('{"Results": []}')
        (reports_dir / SBOM_REPORT).write_text('{"bomFormat": "CycloneDX"}')

        job_store = JobStore(settings=test_settings)
        job_store.mark_running(scan_id)
        job_store.mark_finished(scan_id)

        report = client.get(
            f"/api/v1/scans/{scan_id}/report",
            headers={"X-API-Key": test_api_key},
        )
        sbom = client.get(
            f"/api/v1/scans/{scan_id}/sbom",
            headers={"X-API-Key": test_api_key},
        )

        assert report.status_code == 200
        assert report.json()["Results"] == []
        assert sbom.status_code == 200
        assert sbom.json()["bomFormat"] == "CycloneDX"

    def test_delete_scan(
        self, client: TestClient, test_settings: Settings, test_api_key: str
    ) -> None:
        create = client.post(
            "/api/v1/scans",
            json={"downloadUrl": "https://example.com/project.tar.gz"},
            headers={"X-API-Key": test_api_key},
        )
        scan_id = create.json()["scanId"]
        scan_dir = test_settings.storage_path / scan_id
        assert scan_dir.exists()

        response = client.delete(
            f"/api/v1/scans/{scan_id}",
            headers={"X-API-Key": test_api_key},
        )
        assert response.status_code == 204
        assert not scan_dir.exists()

        get_response = client.get(
            f"/api/v1/scans/{scan_id}",
            headers={"X-API-Key": test_api_key},
        )
        assert get_response.status_code == 404

    def test_rate_limiting(self, client: TestClient) -> None:
        """Test that rate limiting is enforced."""
        from app.services.rate_limiter import RateLimitConfig

        # Create a key with very low rate limit for testing
        api_key_manager: APIKeyManager = client.app.state.api_key_manager
        test_key = api_key_manager.generate_key("rate_limit_test")

        # Set very low limit
        rate_limiter = client.app.state.rate_limiter
        rate_limiter.default_config = RateLimitConfig(
            requests_per_minute=2, requests_per_hour=100
        )

        # First two requests should succeed
        for i in range(2):
            response = client.get(
                "/api/v1/scans",
                headers={"X-API-Key": test_key},
            )
            assert response.status_code == 200

        # Third request should fail with 429
        response = client.get(
            "/api/v1/scans",
            headers={"X-API-Key": test_key},
        )
        assert response.status_code == 429
        assert "Rate limit exceeded" in response.json()["detail"]

    def test_openapi_available(self, client: TestClient) -> None:
        response = client.get("/openapi.json")
        assert response.status_code == 200
        assert "Trivy Scan API" in response.json()["info"]["title"]
