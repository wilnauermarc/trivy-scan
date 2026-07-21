import shutil
import tarfile
from pathlib import Path

from app.config import Settings, get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)

VULNERABILITIES_REPORT = "vulnerabilities.json"
SBOM_REPORT = "sbom.cdx.json"


class FileStorage:
    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._root = self._settings.storage_path.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def get_scan_dir(self, scan_id: str) -> Path:
        return self._root / scan_id

    def get_workspace_dir(self, scan_id: str) -> Path:
        return self.get_scan_dir(scan_id) / "workspace"

    def get_reports_dir(self, scan_id: str) -> Path:
        return self.get_workspace_dir(scan_id) / "reports"

    def get_archive_path(self, scan_id: str) -> Path:
        return self.get_scan_dir(scan_id) / "archive.tar"

    def prepare_scan_dirs(self, scan_id: str) -> tuple[Path, Path]:
        workspace = self.get_workspace_dir(scan_id)
        reports = self.get_reports_dir(scan_id)
        workspace.mkdir(parents=True, exist_ok=True)
        reports.mkdir(parents=True, exist_ok=True)
        return workspace, reports

    def extract_archive(self, archive_path: Path, workspace: Path) -> None:
        if not archive_path.exists():
            raise FileNotFoundError(f"Archive not found: {archive_path}")

        with tarfile.open(archive_path, mode="r:*") as tar:
            members = tar.getmembers()
            for member in members:
                target = (workspace / member.name).resolve()
                if not str(target).startswith(str(workspace.resolve())):
                    raise ValueError(f"Unsafe path in archive: {member.name}")
            tar.extractall(path=workspace, filter="data")

        logger.info("Archive extracted", extra={"workspace": str(workspace)})

    def get_project_root(self, workspace: Path) -> Path:
        """
        Returns the project root directory.
        If the workspace contains a single top-level directory, returns that directory.
        Otherwise, returns the workspace itself.
        """
        if not workspace.exists():
            return workspace

        contents = list(workspace.iterdir())
        # Filter out files, only check directories
        directories = [item for item in contents if item.is_dir()]

        # If there's exactly one directory, it's likely the extracted project
        if len(directories) == 1:
            return directories[0]

        return workspace

    def get_vulnerabilities_report(self, scan_id: str) -> Path:
        return self.get_reports_dir(scan_id) / VULNERABILITIES_REPORT

    def get_sbom_report(self, scan_id: str) -> Path:
        return self.get_reports_dir(scan_id) / SBOM_REPORT

    def delete_scan(self, scan_id: str) -> None:
        scan_dir = self.get_scan_dir(scan_id)
        if scan_dir.exists():
            shutil.rmtree(scan_dir)
            logger.info("Deleted scan artifacts", extra={"scan_id": scan_id})

    def scan_exists(self, scan_id: str) -> bool:
        return self.get_scan_dir(scan_id).exists()
