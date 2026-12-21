#!/usr/bin/env bash
# Run or build cookie-bridge in an Apple Container (https://github.com/apple/container, macOS 26+).
#
# Usage:
#   docker/apple-container.sh build [--prebuilt <bin-dir>] [--arch arm64|amd64] [--tag <image>]
#   docker/apple-container.sh run [cookie-bridge args...]
#   docker/apple-container.sh mcp [cookie-bridge mcp args...]
#   docker/apple-container.sh pull
#
# Environment variables:
#   COOKIE_BRIDGE_IMAGE        Image tag (default: ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest)
#   COOKIE_BRIDGE_CONFIG_DIR   Host config dir to mount (default: ~/.config/cookie-bridge)
#   COOKIE_BRIDGE_PROFILES_DIR Optional host directory containing browser profiles (mounted at /profiles)
#   COOKIE_BRIDGE_CPUS         vCPU count (default: 1)
#   COOKIE_BRIDGE_MEMORY       Memory limit (default: 512M)
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)

IMAGE="${COOKIE_BRIDGE_IMAGE:-ghcr.io/hongkongkiwi-ai-lab/cookie-bridge:latest}"
CONFIG_DIR="${COOKIE_BRIDGE_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/cookie-bridge}"
CPUS="${COOKIE_BRIDGE_CPUS:-1}"
MEMORY="${COOKIE_BRIDGE_MEMORY:-512M}"

require_container_cli() {
    if ! command -v container >/dev/null 2>&1; then
        echo "apple-container.sh: Apple 'container' CLI not found in PATH." >&2
        echo "Install it via: brew install container (requires macOS 26+ on Apple Silicon)." >&2
        exit 1
    fi
}

ensure_system_running() {
    if ! container system status >/dev/null 2>&1; then
        echo "Starting Apple container system service..."
        container system start
    fi
}

run_container() {
    local interactive="$1"
    shift
    require_container_cli
    ensure_system_running

    mkdir -p "$CONFIG_DIR"
    local args=(
        run --rm
        -c "$CPUS"
        -m "$MEMORY"
        -v "$CONFIG_DIR:/data/.config/cookie-bridge"
    )
    if [ "$interactive" = "1" ]; then
        args+=(-i)
    fi
    if [ -n "${COOKIE_BRIDGE_PROFILES_DIR:-}" ]; then
        args+=(-v "$COOKIE_BRIDGE_PROFILES_DIR:/profiles")
    fi
    if [ -n "${DITING_URL:-}" ]; then
        args+=(-e "DITING_URL=$DITING_URL")
    fi
    container "${args[@]}" "$IMAGE" "$@"
}

cmd="${1:-help}"
shift || true

case "$cmd" in
    build)
        require_container_cli
        ensure_system_running
        prebuilt=""
        arch="arm64"
        build_cpus="${COOKIE_BRIDGE_BUILD_CPUS:-4}"
        build_mem="${COOKIE_BRIDGE_BUILD_MEMORY:-4G}"
        local_tag="${COOKIE_BRIDGE_IMAGE:-cookie-bridge:latest}"
        while [ $# -gt 0 ]; do
            case "$1" in
                --prebuilt) prebuilt="${2:?--prebuilt requires a directory}"; shift 2 ;;
                --arch) arch="${2:?--arch requires arm64 or amd64}"; shift 2 ;;
                --tag|-t) local_tag="${2:?--tag requires a tag}"; shift 2 ;;
                *) echo "Unknown build option: $1" >&2; exit 2 ;;
            esac
        done
        if [ -n "$prebuilt" ]; then
            container build \
                -f "$REPO_ROOT/docker/Dockerfile.prebuilt" \
                --build-arg "BIN_DIR=$prebuilt" \
                --platform "linux/$arch" \
                -c "$build_cpus" -m "$build_mem" \
                -t "$local_tag" "$REPO_ROOT"
        else
            container build \
                -f "$REPO_ROOT/Containerfile" \
                --platform "linux/$arch" \
                -c "$build_cpus" -m "$build_mem" \
                -t "$local_tag" "$REPO_ROOT"
        fi
        ;;

    pull)
        require_container_cli
        ensure_system_running
        container image pull "$IMAGE"
        ;;

    run)
        run_container 0 "$@"
        ;;

    mcp)
        run_container 1 mcp "$@"
        ;;

    *)
        sed -n '2,15p' "$0"
        ;;
esac
