from typing import Annotated

from fastapi import Depends, Request

from app.services.scan_service import ScanService
from app.workers.scan_worker import ScanWorker


def get_scan_service() -> ScanService:
    return ScanService()


def get_scan_worker(request: Request) -> ScanWorker:
    return request.app.state.scan_worker


ScanServiceDep = Annotated[ScanService, Depends(get_scan_service)]
ScanWorkerDep = Annotated[ScanWorker, Depends(get_scan_worker)]
