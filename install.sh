#!/bin/sh
set -eu

REPO="FarinM/uhr"
INSTALL_DIR="${UHR_INSTALL_DIR:-$HOME/.local/bin}"
case "$INSTALL_DIR" in
    /) ;;
    */) INSTALL_DIR="${INSTALL_DIR%/}" ;;
esac
VERSION="${UHR_VERSION:-}"

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_target() {
    os=$(uname -s)
    arch=$(uname -m)

    case "$os" in
        Linux)
            if ldd --version 2>&1 | grep -qi musl; then
                err "prebuilt Linux binaries require glibc; build from source with 'cargo build --release'"
            fi
            case "$arch" in
                x86_64 | amd64) printf 'x86_64-unknown-linux-gnu\n' ;;
                aarch64 | arm64) printf 'aarch64-unknown-linux-gnu\n' ;;
                *) err "unsupported Linux architecture: $arch" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                arm64 | aarch64) printf 'aarch64-apple-darwin\n' ;;
                x86_64)
                    # Running under Rosetta 2 on Apple Silicon still reports x86_64.
                    if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
                        printf 'aarch64-apple-darwin\n'
                    else
                        printf 'x86_64-apple-darwin\n'
                    fi
                    ;;
                *) err "unsupported macOS architecture: $arch" ;;
            esac
            ;;
        *)
            err "unsupported operating system: $os (uhr supports Linux and macOS)"
            ;;
    esac
}

resolve_version() {
    if [ -n "$VERSION" ]; then
        case "$VERSION" in
            v*) printf '%s\n' "$VERSION" ;;
            *) printf 'v%s\n' "$VERSION" ;;
        esac
        return
    fi

    url=$(curl -fsSIL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest") \
        || err "failed to resolve latest release version"
    tag="${url##*/}"
    case "$tag" in
        v*) printf '%s\n' "$tag" ;;
        *) err "unexpected release tag from ${url}" ;;
    esac
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{ print $1 }'
    else
        err "required command not found: sha256sum or shasum"
    fi
}

main() {
    need_cmd curl
    need_cmd tar
    need_cmd awk

    target=$(detect_target)
    version=$(resolve_version)
    archive="uhr-${version}-${target}.tar.gz"
    base_url="https://github.com/${REPO}/releases/download/${version}"

    tmp_dir=$(mktemp -d)
    tmp_bin=""
    cleanup() {
        rm -rf "$tmp_dir"
        if [ -n "$tmp_bin" ]; then
            rm -f "$tmp_bin"
        fi
    }
    trap cleanup EXIT
    trap 'cleanup; exit 130' INT
    trap 'cleanup; exit 143' TERM

    say "Downloading uhr ${version} (${target})..."
    curl -fsSL -o "${tmp_dir}/${archive}" "${base_url}/${archive}" \
        || err "failed to download ${base_url}/${archive}"
    curl -fsSL -o "${tmp_dir}/SHA256SUMS.txt" "${base_url}/SHA256SUMS.txt" \
        || err "failed to download ${base_url}/SHA256SUMS.txt"

    expected=$(awk -v file="$archive" '$2 == file || $2 == "*" file { print $1; exit }' "${tmp_dir}/SHA256SUMS.txt")
    [ -n "$expected" ] || err "checksum for ${archive} not found in SHA256SUMS.txt"
    actual=$(sha256_file "${tmp_dir}/${archive}")
    [ "$actual" = "$expected" ] || err "checksum mismatch for ${archive}: expected ${expected}, got ${actual}"

    tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"
    bin_src="${tmp_dir}/uhr-${version}-${target}/uhr"
    [ -f "$bin_src" ] || err "archive did not contain expected binary: ${bin_src}"

    mkdir -p "$INSTALL_DIR"
    # Stage in the destination directory so mv replaces any running binary atomically.
    tmp_bin=$(mktemp "${INSTALL_DIR}/.uhr.XXXXXX")
    cp "$bin_src" "$tmp_bin"
    chmod 755 "$tmp_bin"
    mv -f "$tmp_bin" "${INSTALL_DIR}/uhr"
    tmp_bin=""

    say "Installed uhr ${version} to ${INSTALL_DIR}/uhr"

    case ":${PATH:-}:" in
        *":${INSTALL_DIR}:"*) ;;
        *)
            say ""
            say "${INSTALL_DIR} is not in your PATH. Add it to your shell profile:"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
}

main "$@"
