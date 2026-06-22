from contextlib import asynccontextmanager
from collections.abc import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import scans
from app.config import get_settings
from app.logging_config import setup_logging
from app.services.auth_service import APIKeyManager
from app.services.rate_limiter import RateLimiter, RateLimitConfig
from app.workers.scan_worker import ScanWorker


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    settings = get_settings()
    setup_logging(settings)
    settings.storage_path.mkdir(parents=True, exist_ok=True)

    # Initialize API key manager and rate limiter
    app.state.api_key_manager = APIKeyManager(settings.storage_path)
    app.state.rate_limiter = RateLimiter(
        default_config=RateLimitConfig(
            requests_per_minute=100, requests_per_hour=5000
        )
    )

    # Initialize scan worker
    app.state.scan_worker = ScanWorker()

    yield

    await app.state.scan_worker.shutdown()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(scans.router, prefix=settings.api_prefix)

    @app.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
