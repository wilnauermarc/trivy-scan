from pathlib import Path
import asyncio
import httpx

from app.config import Settings, get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)

# Global HTTP client for connection pooling
_http_client: httpx.AsyncClient | None = None


def get_http_client() -> httpx.AsyncClient:
    """Get or create a persistent HTTP client with connection pooling."""
    global _http_client
    if _http_client is None:
        _http_client = httpx.AsyncClient(
            timeout=None,
            follow_redirects=True,
            limits=httpx.Limits(max_keepalive_connections=5, max_connections=10),
        )
    return _http_client


class DownloadError(Exception):
    """Raised when a download fails or exceeds limits."""


class DownloadService:
    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    async def download_to_file(self, url: str, destination: Path) -> None:
        """Download file with retry logic for timeout resilience.
        
        Args:
            url: URL to download from
            destination: Path to save file to
            
        Raises:
            DownloadError: If download fails after retries
        """
        destination.parent.mkdir(parents=True, exist_ok=True)
        max_bytes = self._settings.download_max_bytes
        total_timeout = self._settings.download_timeout_seconds
        chunk_timeout = self._settings.download_chunk_timeout_seconds
        
        # Retry logic: exponential backoff
        max_retries = 3
        for attempt in range(max_retries):
            try:
                await self._download_with_timeout(
                    url, destination, max_bytes, total_timeout, chunk_timeout
                )
                return
            except httpx.ReadTimeout as exc:
                if attempt < max_retries - 1:
                    wait_time = 2 ** attempt  # 1s, 2s, 4s
                    logger.warning(
                        "Download timeout, retrying",
                        extra={
                            "url": url,
                            "attempt": attempt + 1,
                            "max_retries": max_retries,
                            "wait_seconds": wait_time,
                        },
                    )
                    await asyncio.sleep(wait_time)
                else:
                    raise DownloadError(
                        f"Download failed after {max_retries} attempts: {exc}"
                    ) from exc

    async def _download_with_timeout(
        self, url: str, destination: Path, max_bytes: int, total_timeout: int, chunk_timeout: int
    ) -> None:
        """Internal method to perform download with timeout handling."""
        logger.info(
            "Starting download",
            extra={
                "url": url,
                "destination": str(destination),
                "total_timeout_seconds": total_timeout,
                "chunk_timeout_seconds": chunk_timeout,
            },
        )

        client = get_http_client()
        downloaded = 0

        try:
            # Use only read timeout for each chunk, no total timeout in httpx
            # We handle total timeout separately if needed
            async with client.stream(
                "GET",
                url,
                timeout=httpx.Timeout(None, connect=30, read=chunk_timeout),
            ) as response:
                if response.status_code >= 400:
                    raise DownloadError(
                        f"Download failed with HTTP {response.status_code}: {response.reason_phrase}"
                    )

                content_length = response.headers.get("content-length")
                if content_length is not None:
                    content_length_int = int(content_length)
                    if content_length_int > max_bytes:
                        raise DownloadError(
                            f"Content-Length {content_length_int} bytes exceeds limit of {max_bytes} bytes "
                            f"({content_length_int / (1024**3):.2f} GB vs {max_bytes / (1024**3):.2f} GB)"
                        )
                    logger.info(
                        "Download size confirmed",
                        extra={
                            "size_bytes": content_length_int,
                            "size_mb": round(content_length_int / (1024**2), 2),
                            "url": url,
                        },
                    )

                with destination.open("wb") as file_handle:
                    async for chunk in response.aiter_bytes(chunk_size=256 * 1024):
                        downloaded += len(chunk)
                        if downloaded > max_bytes:
                            raise DownloadError(
                                f"Download exceeded size limit of {max_bytes} bytes ({max_bytes / (1024**3):.2f} GB). "
                                f"Downloaded: {downloaded} bytes ({downloaded / (1024**3):.2f} GB)"
                            )
                        file_handle.write(chunk)
                        logger.debug(
                            "Download progress",
                            extra={
                                "bytes_downloaded": downloaded,
                                "mb_downloaded": round(downloaded / (1024**2), 2),
                            },
                        )

        except httpx.TimeoutException as exc:
            raise DownloadError(
                f"Download chunk timeout after {chunk_timeout} seconds. "
                f"Downloaded: {downloaded} bytes ({downloaded / (1024**3):.2f} GB)"
            ) from exc
        except httpx.HTTPError as exc:
            raise DownloadError(f"Download failed: {exc}") from exc
        except OSError as exc:
            raise DownloadError(f"Failed to write file: {exc}") from exc

        logger.info(
            "Download completed",
            extra={
                "bytes": downloaded,
                "mb": round(downloaded / (1024**2), 2),
                "destination": str(destination),
            },
        )
