#!/usr/bin/env bash
# Builds the .pak. Run on a machine with Docker and push access to a registry that
# your Cloud Proxies can pull from.
#
#   tools/build.sh harbor.example.com/vdefend/vdefend-ssp-mp
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ $# -ne 1 ]]; then
    echo "Usage: tools/build.sh <registry>/<project>/<repository>" >&2
    exit 2
fi
REGISTRY_TAG="$1"

echo "Validating docker installation..."
command -v docker >/dev/null || { echo "Docker is required." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "The Docker daemon is not reachable." >&2; exit 1; }

# The Cloud Proxy runs linux/amd64, and the daemon builds for its own platform.
# On another platform the tests can still run, but the build stops before mp-build.
daemon_platform="$(docker info --format '{{.OSType}}/{{.Architecture}}' 2>/dev/null || true)"
platform_ok=true
case "$daemon_platform" in
    linux/x86_64|linux/amd64) ;;
    *)
        platform_ok=false
        echo "WARNING: The Docker daemon is ${daemon_platform:-unknown}, but the adapter image must be linux/amd64." >&2
        echo "The tests will run, but the build will stop before the image is built." >&2
        ;;
esac

# The Integration SDK 1.2.0+ needs Python 3.12. On 3.13 or later pip falls back to
# the 0.5.x SDK, and the other pinned requirements then fail to build.
PYTHON="${PYTHON:-python3.12}"
py_version() { "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true; }
command -v "$PYTHON" >/dev/null || { echo "Python 3.12 is required (set PYTHON=/path/to/python3.12)." >&2; exit 1; }
[[ "$(py_version "$PYTHON")" == "3.12" ]] || { echo "$PYTHON is not Python 3.12." >&2; exit 1; }

# Just exit the script if the venv doesn't have the required python version.
if [[ -d venv-build && "$(py_version ./venv-build/bin/python)" != "3.12" ]]; then
    echo "The existing venv-build is not Python 3.12. Delete it (rm -rf venv-build) and run this script again." >&2
    exit 1
fi

if [[ ! -d venv-build ]]; then
    echo "Creating new virtual environment..."
    "$PYTHON" -m venv venv-build
fi

echo "Installing requirements..."
./venv-build/bin/pip install --quiet --upgrade pip
./venv-build/bin/pip install --quiet -r requirements.txt

echo "Running the test suite..."
./venv-build/bin/python -m pytest tests -q

if [[ "$platform_ok" != true ]]; then
    echo >&2
    echo "Stopping before the build: the Docker daemon is ${daemon_platform:-unknown}, not linux/amd64." >&2
    echo "The tests passed. Run this script on an x86_64 Linux Docker host to build the pak." >&2
    exit 1
fi

./venv-build/bin/python tools/set_base_image.py

echo "Building the pak and pushing the adapter image..."
# mp-build draws its progress spinner with prompt_toolkit, which needs a terminal.
# Without one (CI, pipes) it hangs on the first spinner, so --no-ttl switches to plain log output.
mp_build_args=(--path . --registry-tag "$REGISTRY_TAG")
[[ -t 0 && -t 1 ]] || mp_build_args+=(--no-ttl)
./venv-build/bin/mp-build "${mp_build_args[@]}"

echo
echo "Done. Install build/*.pak from Integrations > Repository in VCF Operations."
