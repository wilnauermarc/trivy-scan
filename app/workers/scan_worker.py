import asyncio
from collections.abc import Callable, Coroutine
from typing import Any

from app.logging_config import get_logger

logger = get_logger(__name__)


class ScanWorker:
    """Dispatches scan jobs to asyncio background tasks."""

    def __init__(self) -> None:
        self._tasks: set[asyncio.Task[Any]] = set()

    def submit(self, coro: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(self._run_with_logging(coro))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run_with_logging(self, coro: Coroutine[Any, Any, None]) -> None:
        try:
            await coro
        except Exception:
            logger.exception("Unhandled error in background scan task")

    async def shutdown(self) -> None:
        if not self._tasks:
            return
        logger.info("Waiting for background scan tasks", extra={"count": len(self._tasks)})
        await asyncio.gather(*self._tasks, return_exceptions=True)


def create_scan_task(
    scan_service_factory: Callable[[], Coroutine[Any, Any, None]],
) -> Callable[[str], Coroutine[Any, Any, None]]:
    async def run_scan(scan_id: str) -> None:
        await scan_service_factory(scan_id)

    return run_scan
