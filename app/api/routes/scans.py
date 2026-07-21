from fastapi import APIRouter, HTTPException, status
from fastapi.responses import FileResponse

from app.api.dependencies import ScanServiceDep, ScanWorkerDep, APIKeyDep
from app.models.schemas import CreateScanRequest, ScanListItem, ScanResponse
from app.services.scan_service import ScanNotFoundError, ScanNotReadyError

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    body: CreateScanRequest,
    scan_service: ScanServiceDep,
    worker: ScanWorkerDep,
    api_key: APIKeyDep,
) -> ScanResponse:
    response = scan_service.create_scan(str(body.download_url), body.project_path)
    worker.submit(scan_service.execute_scan(response.scan_id))
    return response


@router.get("", response_model=list[ScanListItem])
def list_scans(
    scan_service: ScanServiceDep,
    api_key: APIKeyDep,
) -> list[ScanListItem]:
    return scan_service.list_scans()


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: str,
    scan_service: ScanServiceDep,
    api_key: APIKeyDep,
) -> ScanResponse:
    try:
        return scan_service.get_scan(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/{scan_id}/report")
def get_scan_report(
    scan_id: str,
    scan_service: ScanServiceDep,
    api_key: APIKeyDep,
) -> FileResponse:
    try:
        path = scan_service.get_report_path(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ScanNotReadyError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    return FileResponse(
        path=path,
        media_type="application/json",
        filename="vulnerabilities.json",
    )


@router.get("/{scan_id}/sbom")
def get_scan_sbom(
    scan_id: str,
    scan_service: ScanServiceDep,
    api_key: APIKeyDep,
) -> FileResponse:
    try:
        path = scan_service.get_sbom_path(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ScanNotReadyError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    return FileResponse(
        path=path,
        media_type="application/json",
        filename="sbom.cdx.json",
    )


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: str,
    scan_service: ScanServiceDep,
    api_key: APIKeyDep,
) -> None:
    try:
        scan_service.delete_scan(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
