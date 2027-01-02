#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests scripts/sbom-check.sh against a small SBOM and broken copies of it, so
# it runs offline and without Gradle. `make sbom-check-test`.
set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
# shellcheck disable=SC2064  # expand TMP now
trap "rm -rf '${TMP}'" EXIT INT TERM
runs=0 fails=0

# expect name want-rc want-text file: run the check on file and compare its
# exit status and output.
expect() {
	local name=$1 want=$2 text=$3 rc=0 out
	runs=$((runs + 1))
	out=$("${SCRIPT_DIR}/sbom-check.sh" "$4" 2>&1) || rc=$?
	if [ "${rc}" -ne "${want}" ] || [[ "${out}" != *"${text}"* ]]; then
		fails=$((fails + 1))
		echo "FAIL ${name}: exit ${rc}, want ${want} and '${text}'; output: ${out}"
	fi
}

# broken name want-text jq-filter: the good SBOM changed by the filter is refused.
broken() {
	jq "$3" "${TMP}/good.json" > "${TMP}/broken.json"
	expect "$1" 1 "$2" "${TMP}/broken.json"
}

# The three ways CycloneDX states a licence: an SPDX id, a name, an expression.
cat > "${TMP}/good.json" <<'EOF'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "components": [
    {"type": "library", "group": "com.example", "name": "by-id", "version": "1.0",
     "licenses": [{"license": {"id": "Apache-2.0"}}]},
    {"type": "library", "group": "com.example", "name": "by-name", "version": "2.0",
     "licenses": [{"license": {"name": "Example Licence", "url": "https://example.com/licence"}}]},
    {"type": "library", "group": "com.example", "name": "by-expression", "version": "3.0",
     "licenses": [{"expression": "MIT OR Apache-2.0"}]}
  ]
}
EOF

expect "good" 0 "3 components" "${TMP}/good.json"

broken "other format" "bomFormat is not CycloneDX" '.bomFormat = "SPDX"'
broken "no format" "bomFormat is not CycloneDX" 'del(.bomFormat)'
broken "no components key" "no components" 'del(.components)'
broken "empty components" "no components" '.components = []'
broken "component not an object" "component 1: not an object" '.components[1] = "x"'
broken "version missing" "component 1 (com.example:by-name): no version" 'del(.components[1].version)'
broken "version blank" "(com.example:by-id): no version" '.components[0].version = " "'
broken "version unspecified" "(com.example:by-id): no version" '.components[0].version = "unspecified"'
broken "licences missing" "(com.example:by-expression): no licence" 'del(.components[2].licenses)'
broken "licences empty" "(com.example:by-id): no licence" '.components[0].licenses = []'
broken "licence without id or name" "(com.example:by-id): no licence" '.components[0].licenses = [{"license": {"url": "https://example.com"}}]'
broken "blank expression" "(com.example:by-expression): no licence" '.components[2].licenses = [{"expression": ""}]'
# A property of the wrong type is a defect even beside a good one.
broken "null expression beside a licence" "(com.example:by-id): no licence" '.components[0].licenses = [{"license": {"id": "MIT"}, "expression": null}]'
broken "numeric expression beside a licence" "(com.example:by-id): no licence" '.components[0].licenses = [{"license": {"id": "MIT"}, "expression": 5}]'
broken "null licence beside an expression" "(com.example:by-id): no licence" '.components[0].licenses = [{"license": null, "expression": "MIT"}]'
broken "numeric id beside a name" "(com.example:by-id): no licence" '.components[0].licenses = [{"license": {"id": 5, "name": "X"}}]'
broken "null name beside an id" "(com.example:by-id): no licence" '.components[0].licenses = [{"license": {"id": "MIT", "name": null}}]'
broken "null components" "component 1 (com.example:by-name): components is not a list" '.components[1].components = null'
broken "second defect also named" "(com.example:by-name): no licence" 'del(.components[0].version, .components[1].licenses)'
broken "not an object" "not one JSON object" '[.]'

# A component may hold components of its own, to any depth: by-id holds two and
# the second of them holds one.
jq '.components[1] as $sound | .components[0].components = [
	($sound | .name = "inner"),
	($sound | .name = "middle" | .components = [$sound | .name = "deep"])]' \
	"${TMP}/good.json" > "${TMP}/nested.json"
mv "${TMP}/nested.json" "${TMP}/good.json"
expect "nested components counted" 0 "6 components" "${TMP}/good.json"

broken "nested version missing" "component 0.0 (com.example:inner): no version" 'del(.components[0].components[0].version)'
broken "nested licences missing" "component 0.1 (com.example:middle): no licence" 'del(.components[0].components[1].licenses)'
broken "deep version missing" "component 0.1.0 (com.example:deep): no version" 'del(.components[0].components[1].components[0].version)'
broken "deep licences missing" "component 0.1.0 (com.example:deep): no licence" 'del(.components[0].components[1].components[0].licenses)'
broken "nested component not an object" "component 0.0: not an object" '.components[0].components[0] = "x"'
broken "nested components not a list" "component 0.1 (com.example:middle): components is not a list" '.components[0].components[1].components = {"a": 1}'
broken "nested components null" "component 0.0 (com.example:inner): components is not a list" '.components[0].components[0].components = null'
broken "deepest components null" "component 0.1.0 (com.example:deep): components is not a list" '.components[0].components[1].components[0].components = null'
broken "nested licence null" "component 0.0 (com.example:inner): no licence" '.components[0].components[0].licenses = [{"license": null, "expression": "MIT"}]'
jq '.components[1].components = [] | .components[0].components[0].components = []' "${TMP}/good.json" > "${TMP}/none.json"
expect "components empty lists" 0 "6 components" "${TMP}/none.json"

printf '{"bomFormat": "CycloneDX",' > "${TMP}/truncated.json"
expect "truncated JSON" 1 "not valid JSON" "${TMP}/truncated.json"
: > "${TMP}/empty.json"
expect "empty file" 1 "not one JSON object" "${TMP}/empty.json"
expect "missing file" 1 "no such file" "${TMP}/absent.json"

[ "${fails}" -eq 0 ] || { echo "sbom-check-test: ${fails} of ${runs} failed"; exit 1; }
echo "sbom-check-test: all ${runs} passed"
