#!/bin/sh
set -eu

REPO="atbe/subhop"
INSTALL_DIR="${SUBHOP_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${SUBHOP_VERSION:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)
      shift
      INSTALL_DIR="$1"
      ;;
    --version)
      shift
      VERSION="$1"
      ;;
    -h|--help)
      cat <<'EOF'
Install subhop from GitHub Releases (with SHA-256 verification and go install fallback).

Usage:
  curl -fsSL https://raw.githubusercontent.com/atbe/subhop/main/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/atbe/subhop/main/install.sh | sh -s -- --version v0.1.0

Options:
  --dir <path>        Install directory (default: ~/.local/bin or $SUBHOP_INSTALL_DIR)
  --version <tag>     Install a specific release tag (e.g. v0.1.0)
EOF
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

detect_os() {
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$os" in
    linux|darwin) printf '%s' "$os" ;;
    *)
      echo "error: unsupported OS: $os (supported: linux, darwin)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) printf 'amd64' ;;
    arm64|aarch64) printf 'arm64' ;;
    *)
      echo "error: unsupported architecture: $arch (supported: amd64, arm64)" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    return 1
  fi
}

fallback_go_install() {
  if ! command -v go >/dev/null 2>&1; then
    echo "error: no release binary available and Go is not installed." >&2
    echo "Install Go 1.24+ or download a release manually from https://github.com/$REPO/releases" >&2
    exit 1
  fi
  target_ref="latest"
  if [ -n "$PINNED_VERSION" ]; then
    target_ref="$PINNED_VERSION"
  fi
  echo "Falling back to: go install github.com/$REPO@$target_ref"
  mkdir -p "$INSTALL_DIR"
  GOBIN="$INSTALL_DIR" go install "github.com/$REPO@$target_ref"
}

PINNED_VERSION="$VERSION"
OS="$(detect_os)"
ARCH="$(detect_arch)"

if [ -z "$VERSION" ]; then
  EFFECTIVE_URL="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null || true)"
  case "$EFFECTIVE_URL" in
    */releases/tag/*)
      VERSION="${EFFECTIVE_URL##*/releases/tag/}"
      ;;
  esac
fi
if [ -z "$VERSION" ]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
fi

TMPDIR_WORK="$(mktemp -d)"
cleanup() {
  command rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT INT TERM

INSTALLED_FROM_RELEASE=0
if [ -n "$VERSION" ]; then
  ARCHIVE="subhop_${VERSION}_${OS}_${ARCH}.tar.gz"
  BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
  echo "Downloading subhop $VERSION ($OS/$ARCH)..."
  if curl -fsSL "$BASE_URL/$ARCHIVE" -o "$TMPDIR_WORK/$ARCHIVE" 2>/dev/null; then
    if ! curl -fsSL "$BASE_URL/checksums.txt" -o "$TMPDIR_WORK/checksums.txt" 2>/dev/null; then
      echo "error: downloaded $ARCHIVE but failed to download checksums.txt; refusing unverified install" >&2
      exit 1
    fi
    EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) {print $1; exit}' "$TMPDIR_WORK/checksums.txt")"
    if [ -z "$EXPECTED" ]; then
      echo "error: checksum entry for $ARCHIVE not found in checksums.txt" >&2
      exit 1
    fi
    ACTUAL="$(sha256_file "$TMPDIR_WORK/$ARCHIVE")"
    if [ "$EXPECTED" != "$ACTUAL" ]; then
      echo "error: SHA-256 mismatch for $ARCHIVE (expected $EXPECTED, got $ACTUAL)" >&2
      exit 1
    fi
    echo "SHA-256 verified ($ACTUAL)."
    tar -xzf "$TMPDIR_WORK/$ARCHIVE" -C "$TMPDIR_WORK"
    mkdir -p "$INSTALL_DIR"
    install -m 0755 "$TMPDIR_WORK/subhop" "$INSTALL_DIR/subhop"
    INSTALLED_FROM_RELEASE=1
  else
    echo "Release archive not found for $VERSION ($OS/$ARCH)."
  fi
fi

if [ "$INSTALLED_FROM_RELEASE" -eq 0 ]; then
  fallback_go_install
fi

echo "Installed subhop to $INSTALL_DIR/subhop"

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo ""
    echo "Add $INSTALL_DIR to your PATH:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

echo ""
echo "Next steps:"
echo "  1. Initialize subhop and inspect detected accounts:"
echo "       subhop init"
echo "  2. Check credentials, permissions, and storage health:"
echo "       subhop doctor"
