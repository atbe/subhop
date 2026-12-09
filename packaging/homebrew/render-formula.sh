#!/usr/bin/env sh
# Render Formula/subhop.rb from packaging/homebrew/subhop.rb.tmpl using release checksums.
#
# Usage:
#   packaging/homebrew/render-formula.sh --version v0.3.0 --checksums dist/checksums.txt [--output Formula/subhop.rb]
# Or with explicit SHA environment variables:
#   VERSION=v0.3.0 DARWIN_ARM64_SHA=... DARWIN_AMD64_SHA=... LINUX_ARM64_SHA=... LINUX_AMD64_SHA=... \
#     packaging/homebrew/render-formula.sh [--output Formula/subhop.rb]
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TEMPLATE="${SCRIPT_DIR}/subhop.rb.tmpl"
VERSION="${VERSION:-}"
CHECKSUMS_FILE=""
OUTPUT_FILE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="$2"
      shift 2
      ;;
    --checksums)
      CHECKSUMS_FILE="$2"
      shift 2
      ;;
    --template)
      TEMPLATE="$2"
      shift 2
      ;;
    --output|-o)
      OUTPUT_FILE="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  echo "error: --version (or VERSION env) is required (e.g. v0.3.0)" >&2
  exit 1
fi
if [ ! -f "$TEMPLATE" ]; then
  echo "error: template not found: $TEMPLATE" >&2
  exit 1
fi

if [ -n "$CHECKSUMS_FILE" ]; then
  if [ ! -f "$CHECKSUMS_FILE" ]; then
    echo "error: checksums file not found: $CHECKSUMS_FILE" >&2
    exit 1
  fi
  DARWIN_ARM64_SHA=$(awk '/darwin_arm64\.tar\.gz$/ {print $1}' "$CHECKSUMS_FILE")
  DARWIN_AMD64_SHA=$(awk '/darwin_amd64\.tar\.gz$/ {print $1}' "$CHECKSUMS_FILE")
  LINUX_ARM64_SHA=$(awk '/linux_arm64\.tar\.gz$/ {print $1}' "$CHECKSUMS_FILE")
  LINUX_AMD64_SHA=$(awk '/linux_amd64\.tar\.gz$/ {print $1}' "$CHECKSUMS_FILE")
fi

check_sha() {
  name="$1"
  val="$2"
  if ! printf '%s' "$val" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "error: invalid or missing SHA-256 for ${name}: '${val}'" >&2
    exit 1
  fi
}

check_sha "DARWIN_ARM64_SHA" "${DARWIN_ARM64_SHA:-}"
check_sha "DARWIN_AMD64_SHA" "${DARWIN_AMD64_SHA:-}"
check_sha "LINUX_ARM64_SHA" "${LINUX_ARM64_SHA:-}"
check_sha "LINUX_AMD64_SHA" "${LINUX_AMD64_SHA:-}"

VERSION_NO_V="${VERSION#v}"

render() {
  sed \
    -e "s|{{VERSION_NO_V}}|${VERSION_NO_V}|g" \
    -e "s|{{VERSION}}|${VERSION}|g" \
    -e "s|{{DARWIN_ARM64_SHA}}|${DARWIN_ARM64_SHA}|g" \
    -e "s|{{DARWIN_AMD64_SHA}}|${DARWIN_AMD64_SHA}|g" \
    -e "s|{{LINUX_ARM64_SHA}}|${LINUX_ARM64_SHA}|g" \
    -e "s|{{LINUX_AMD64_SHA}}|${LINUX_AMD64_SHA}|g" \
    "$TEMPLATE"
}

if [ -n "$OUTPUT_FILE" ]; then
  mkdir -p "$(dirname -- "$OUTPUT_FILE")"
  render > "$OUTPUT_FILE"
else
  render
fi
