from dataclasses import dataclass
from pathlib import Path

import docker
from docker.errors import DockerException, ImageNotFound

from app.config import Settings, get_settings
from app.logging_config import get_logger
from app.storage.file_storage import SBOM_REPORT, VULNERABILITIES_REPORT

logger = get_logger(__name__)


class TrivyError(Exception):
    """Raised when a Trivy scan fails."""


@dataclass(frozen=True)
class _TrivyMount:
    volumes: dict[str, dict[str, str]]
    workspace: str
    reports_dir: str


class TrivyService:
    def __init__(self, settings: Settings | None = None, docker_client: docker.DockerClient | None = None) -> None:
        self._settings = settings or get_settings()
        self._client = docker_client

    def _get_client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = docker.from_env()
        return self._client

    def _resolve_mount(self, workspace: Path) -> _TrivyMount:
        workspace = workspace.resolve()
        data_mount = self._settings.data_mount_path.resolve()

        if self._settings.docker_scan_volume:
            relative = workspace.relative_to(data_mount)
            bind_root = "/data"
            trivy_workspace = f"{bind_root}/{relative.as_posix()}"
            return _TrivyMount(
                volumes={self._settings.docker_scan_volume: {"bind": bind_root, "mode": "rw"}},
                workspace=trivy_workspace,
                reports_dir=f"{trivy_workspace}/reports",
            )

        if self._settings.host_data_mount_path:
            relative = workspace.relative_to(data_mount)
            host_workspace = (self._settings.host_data_mount_path.resolve() / relative).resolve()
            return _TrivyMount(
                volumes={str(host_workspace): {"bind": "/mnt", "mode": "rw"}},
                workspace="/mnt",
                reports_dir="/mnt/reports",
            )

        return _TrivyMount(
            volumes={str(workspace): {"bind": "/mnt", "mode": "rw"}},
            workspace="/mnt",
            reports_dir="/mnt/reports",
        )

    def _run_trivy(self, workspace: Path, command: list[str], scan_id: str) -> None:
        client = self._get_client()
        mount = self._resolve_mount(workspace)

        logger.info(
            "Running Trivy",
            extra={"scan_id": scan_id, "command": " ".join(command), "volumes": list(mount.volumes)},
        )

        try:
            output = client.containers.run(
                image=self._settings.trivy_image,
                command=command,
                volumes=mount.volumes,
                remove=True,
            )
            if output:
                logger.debug(
                    "Trivy output",
                    extra={"scan_id": scan_id, "output": output.decode("utf-8", errors="replace")},
                )
        except ImageNotFound as exc:
            raise TrivyError(
                f"Trivy image '{self._settings.trivy_image}' not found. Pull it with: "
                f"docker pull {self._settings.trivy_image}"
            ) from exc
        except DockerException as exc:
            raise TrivyError(f"Trivy scan failed: {exc}") from exc

    def scan_vulnerabilities(self, project_root: Path, workspace: Path, scan_id: str) -> Path:
        reports_dir = workspace / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        output_path = reports_dir / VULNERABILITIES_REPORT
        mount = self._resolve_mount(workspace)
        
        # Get the relative path from workspace to project_root for scanning
        try:
            relative_project = project_root.relative_to(workspace)
            scan_target = f"{mount.workspace}/{relative_project.as_posix()}"
        except ValueError:
            # project_root is not within workspace, use it as-is
            scan_target = mount.workspace

        command = [
            "fs",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--output",
            f"{mount.reports_dir}/{VULNERABILITIES_REPORT}",
            scan_target,
        ]
        self._run_trivy(workspace, command, scan_id)

        if not output_path.exists():
            raise TrivyError(f"Vulnerability report was not created at {output_path}")

        return output_path

    def generate_sbom(self, project_root: Path, workspace: Path, scan_id: str) -> Path:
        reports_dir = workspace / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        output_path = reports_dir / SBOM_REPORT
        mount = self._resolve_mount(workspace)
        
        # Get the relative path from workspace to project_root for scanning
        try:
            relative_project = project_root.relative_to(workspace)
            scan_target = f"{mount.workspace}/{relative_project.as_posix()}"
        except ValueError:
            # project_root is not within workspace, use it as-is
            scan_target = mount.workspace

        command = [
            "fs",
            "--format",
            "cyclonedx",
            "--output",
            f"{mount.reports_dir}/{SBOM_REPORT}",
            scan_target,
        ]
        self._run_trivy(workspace, command, scan_id)

        if not output_path.exists():
            raise TrivyError(f"SBOM report was not created at {output_path}")

        return output_path
