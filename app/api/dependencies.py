from typing import Annotated

from fastapi import Depends, HTTPException, Header, Request, status

from app.config import get_settings
from app.services.auth_service import APIKeyManager
from app.services.rate_limiter import RateLimiter
from app.services.scan_service import ScanService
from app.workers.scan_worker import ScanWorker


def get_scan_service() -> ScanService:
    return ScanService()


def get_scan_worker(request: Request) -> ScanWorker:
    return request.app.state.scan_worker


def get_api_key_manager(request: Request) -> APIKeyManager:
    return request.app.state.api_key_manager


def get_rate_limiter(request: Request) -> RateLimiter:
    return request.app.state.rate_limiter


async def verify_api_key(
    x_api_key: str | None = Header(None),
    api_key_manager: APIKeyManager = Depends(get_api_key_manager),
    rate_limiter: RateLimiter = Depends(get_rate_limiter),
) -> str:
    """Verify API key and check rate limits.

    Args:
        x_api_key: API key from X-API-Key header.
        api_key_manager: API key manager instance.
        rate_limiter: Rate limiter instance.

    Returns:
        The key_id if valid.

    Raises:
        HTTPException: If API key is missing, invalid, or rate limited.
    """
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key. Provide X-API-Key header.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Strip whitespace to handle copy-paste issues
    x_api_key = x_api_key.strip()

    # Validate API key
    is_valid, key_id = api_key_manager.validate_key(x_api_key)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check rate limits
    is_allowed, stats = rate_limiter.check_limit(key_id)
    if not is_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. {stats}",
        )

    return key_id


ScanServiceDep = Annotated[ScanService, Depends(get_scan_service)]
ScanWorkerDep = Annotated[ScanWorker, Depends(get_scan_worker)]
APIKeyDep = Annotated[str, Depends(verify_api_key)]
