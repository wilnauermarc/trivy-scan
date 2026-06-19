#!/usr/bin/env python3
"""Optional: Trivy-Image vor dem ersten Scan laden."""

import os
import sys

import docker
from docker.errors import DockerException, ImageNotFound


def main() -> int:
    image = os.environ.get("TRIVY_IMAGE", "aquasec/trivy:latest")

    try:
        client = docker.from_env()
        client.images.get(image)
        print(f"Trivy image already present: {image}")
        return 0
    except ImageNotFound:
        print(f"Pulling Trivy image: {image}")
    except DockerException as exc:
        print(f"WARNING: Docker not available ({exc})", file=sys.stderr)
        return 0

    try:
        client = docker.from_env()
        for line in client.images.pull(image, stream=True, decode=True):
            status = line.get("status")
            if status:
                print(status)
        return 0
    except DockerException as exc:
        print(f"WARNING: Could not pull Trivy image ({exc})", file=sys.stderr)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
