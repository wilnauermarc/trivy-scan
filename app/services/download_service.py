from pathlib import Path

import httpx

from app.config import Settings, get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)


class DownloadError(Exception):
    """Raised when a download fails or exceeds limits."""


class DownloadService:
    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    async def download_to_file(self, url: str, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        max_bytes = self._settings.download_max_bytes
        timeout = httpx.Timeout(self._settings.download_timeout_seconds)

        logger.info("Starting download", extra={"url": url, "destination": str(destination)})

        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
                async with client.stream("GET", url) as response:
                    if response.status_code >= 400:
                        raise DownloadError(
                            f"Download failed with HTTP {response.status_code}: {response.reason_phrase}"
                        )

                    content_length = response.headers.get("content-length")
                    if content_length is not None and int(content_length) > max_bytes:
                        raise DownloadError(
                            f"Content-Length {content_length} exceeds limit of {max_bytes} bytes"
                        )

                    downloaded = 0
                    with destination.open("wb") as file_handle:
                        async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                            downloaded += len(chunk)
                            if downloaded > max_bytes:
                                raise DownloadError(
                                    f"Download exceeded size limit of {max_bytes} bytes"
                                )
                            file_handle.write(chunk)

        except httpx.TimeoutException as exc:
            raise DownloadError(
                f"Download timed out after {self._settings.download_timeout_seconds} seconds"
            ) from exc
        except httpx.HTTPError as exc:
            raise DownloadError(f"Download failed: {exc}") from exc

        logger.info("Download completed", extra={"bytes": downloaded, "destination": str(destination)})
