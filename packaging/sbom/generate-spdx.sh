#!/usr/bin/env sh
# Generate a deterministic SPDX 2.3 JSON SBOM for subhop release tarballs.
#
# subhop is strictly Go stdlib only (0 external dependencies in go.mod).
# This script enforces that invariant before writing the SBOM so any accidental
# third-party dependency breaks the release build instead of shipping undocumented.
#
# Usage:
#   packaging/sbom/generate-spdx.sh --version v0.3.0 --checksums dist/checksums.txt --output dist/subhop_v0.3.0.spdx.json
set -eu

VERSION="${VERSION:-}"
CHECKSUMS_FILE=""
OUTPUT_FILE=""
GO_MOD="${GO_MOD:-go.mod}"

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
    --output|-o)
      OUTPUT_FILE="$2"
      shift 2
      ;;
    --go-mod)
      GO_MOD="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$VERSION" ] || [ -z "$CHECKSUMS_FILE" ] || [ -z "$OUTPUT_FILE" ]; then
  echo "error: --version, --checksums, and --output are required" >&2
  exit 2
fi
if [ ! -f "$CHECKSUMS_FILE" ]; then
  echo "error: checksums file not found: $CHECKSUMS_FILE" >&2
  exit 1
fi
if [ ! -f "$GO_MOD" ]; then
  echo "error: go.mod not found: $GO_MOD" >&2
  exit 1
fi

if grep -Eq '^[[:space:]]*require[[:space:]]' "$GO_MOD"; then
  echo "error: go.mod contains external require directives; subhop must remain Go stdlib only" >&2
  exit 1
fi

GO_VERSION=$(go env GOVERSION 2>/dev/null || awk '/^go / {print "go"$2}' "$GO_MOD")
CREATED_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
VER_NO_V="${VERSION#v}"
DOC_NS="https://github.com/atbe/subhop/releases/download/${VERSION}/subhop_${VERSION}.spdx.json"

mkdir -p "$(dirname -- "$OUTPUT_FILE")"

{
  printf '{\n'
  printf '  "spdxVersion": "SPDX-2.3",\n'
  printf '  "dataLicense": "CC0-1.0",\n'
  printf '  "SPDXID": "SPDXRef-DOCUMENT",\n'
  printf '  "name": "subhop-%s",\n' "$VERSION"
  printf '  "documentNamespace": "%s",\n' "$DOC_NS"
  printf '  "creationInfo": {\n'
  printf '    "created": "%s",\n' "$CREATED_AT"
  printf '    "creators": [\n'
  printf '      "Tool: subhop-generate-spdx",\n'
  printf '      "Organization: atbe"\n'
  printf '    ]\n'
  printf '  },\n'
  printf '  "packages": [\n'
  printf '    {\n'
  printf '      "SPDXID": "SPDXRef-Package-subhop",\n'
  printf '      "name": "subhop",\n'
  printf '      "versionInfo": "%s",\n' "$VER_NO_V"
  printf '      "downloadLocation": "https://github.com/atbe/subhop/releases/tag/%s",\n' "$VERSION"
  printf '      "filesAnalyzed": false,\n'
  printf '      "licenseConcluded": "MIT",\n'
  printf '      "licenseDeclared": "MIT",\n'
  printf '      "copyrightText": "NOASSERTION",\n'
  printf '      "externalRefs": [\n'
  printf '        {\n'
  printf '          "referenceCategory": "PACKAGE-MANAGER",\n'
  printf '          "referenceType": "purl",\n'
  printf '          "referenceLocator": "pkg:golang/github.com/atbe/subhop@%s"\n' "$VERSION"
  printf '        }\n'
  printf '      ]\n'
  printf '    },\n'
  printf '    {\n'
  printf '      "SPDXID": "SPDXRef-Package-golang-stdlib",\n'
  printf '      "name": "go-stdlib",\n'
  printf '      "versionInfo": "%s",\n' "$GO_VERSION"
  printf '      "downloadLocation": "https://go.dev/dl/",\n'
  printf '      "filesAnalyzed": false,\n'
  printf '      "licenseConcluded": "BSD-3-Clause",\n'
  printf '      "licenseDeclared": "BSD-3-Clause",\n'
  printf '      "copyrightText": "NOASSERTION"\n'
  printf '    }'

  while read -r sha fname; do
    [ -z "$sha" ] && continue
    spdx_id=$(printf 'SPDXRef-Asset-%s' "$fname" | sed 's/[^a-zA-Z0-9.-]/-/g')
    printf ',\n'
    printf '    {\n'
    printf '      "SPDXID": "%s",\n' "$spdx_id"
    printf '      "name": "%s",\n' "$fname"
    printf '      "versionInfo": "%s",\n' "$VER_NO_V"
    printf '      "downloadLocation": "https://github.com/atbe/subhop/releases/download/%s/%s",\n' "$VERSION" "$fname"
    printf '      "filesAnalyzed": false,\n'
    printf '      "checksums": [\n'
    printf '        {\n'
    printf '          "algorithm": "SHA256",\n'
    printf '          "checksumValue": "%s"\n' "$sha"
    printf '        }\n'
    printf '      ],\n'
    printf '      "licenseConcluded": "MIT",\n'
    printf '      "licenseDeclared": "MIT",\n'
    printf '      "copyrightText": "NOASSERTION"\n'
    printf '    }'
  done < "$CHECKSUMS_FILE"

  printf '\n  ],\n'
  printf '  "relationships": [\n'
  printf '    {\n'
  printf '      "spdxElementId": "SPDXRef-DOCUMENT",\n'
  printf '      "relationshipType": "DESCRIBES",\n'
  printf '      "relatedSpdxElement": "SPDXRef-Package-subhop"\n'
  printf '    },\n'
  printf '    {\n'
  printf '      "spdxElementId": "SPDXRef-Package-golang-stdlib",\n'
  printf '      "relationshipType": "BUILD_TOOL_OF",\n'
  printf '      "relatedSpdxElement": "SPDXRef-Package-subhop"\n'
  printf '    }'

  while read -r sha fname; do
    [ -z "$sha" ] && continue
    spdx_id=$(printf 'SPDXRef-Asset-%s' "$fname" | sed 's/[^a-zA-Z0-9.-]/-/g')
    printf ',\n'
    printf '    {\n'
    printf '      "spdxElementId": "%s",\n' "$spdx_id"
    printf '      "relationshipType": "GENERATED_FROM",\n'
    printf '      "relatedSpdxElement": "SPDXRef-Package-subhop"\n'
    printf '    }'
  done < "$CHECKSUMS_FILE"

  printf '\n  ]\n'
  printf '}\n'
} > "$OUTPUT_FILE"
