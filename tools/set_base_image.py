#!/usr/bin/env python3
"""Points the Dockerfile at the base image of the installed Integration SDK.

SDK releases differ here. 1.2.0 pulls the base image from the Broadcom registry,
while later code builds it locally under a short tag. The right value depends on
the SDK that mp-build runs from, so build.sh sets it at build time.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import vmware_aria_operations_integration_sdk as sdk
from vmware_aria_operations_integration_sdk import constant
from vmware_aria_operations_integration_sdk import docker_wrapper

DOCKERFILE = Path(__file__).resolve().parent.parent / "Dockerfile"


def base_image() -> str:
    versions = json.loads((Path(sdk.__file__).parent / "container_versions.json").read_text())
    tag = f"{constant.CONTAINER_BASE_NAME}:python-{versions['base_image']['version']}"
    if hasattr(docker_wrapper, "ensure_base_image_exists"):
        return tag  # mp-build builds this image locally.
    return f"{constant.CONTAINER_REGISTRY_HOST}/{constant.CONTAINER_REGISTRY_PATH}/{tag}"


def main() -> None:
    image = base_image()
    text = DOCKERFILE.read_text()
    updated = re.sub(r"^FROM .*$", f"FROM {image}", text, count=1, flags=re.M)
    DOCKERFILE.write_text(updated)
    print(f"Base image: {image}")


if __name__ == "__main__":
    main()
