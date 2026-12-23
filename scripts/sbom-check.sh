#!/usr/bin/env bash
# Checks the shape of a CycloneDX JSON SBOM: one valid JSON document, bomFormat
# CycloneDX, at least one component, and a version and a licence on every
# component. It does not judge the licences. Needs jq; `make sbom` runs it.
#   scripts/sbom-check.sh <sbom.json>
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <sbom.json>" >&2; exit 2; }
SBOM=$1
[ -f "${SBOM}" ] || { echo "sbom-check: ${SBOM}: no such file" >&2; exit 1; }

# One line per defect; jq itself fails on invalid JSON.
if ! defects=$(jq -rs '
	def text: type == "string" and test("\\S");
	def list: if type == "array" then . else [] end;
	def licensed: list | length > 0 and all(.[];
		type == "object" and ((.expression | text)
			or (.license | type == "object" and ((.id | text) or (.name | text)))));
	if length != 1 or (.[0] | type) != "object" then "not one JSON object"
	else .[0]
		| (if .bomFormat == "CycloneDX" then empty else "bomFormat is not CycloneDX" end),
		  (if (.components | list | length) > 0 then empty else "no components" end),
		  (.components | list | to_entries[]
			| .key as $i | .value
			| if type != "object" then "component \($i): not an object"
			  else "component \($i) (\(.group // "" | tostring):\(.name // "" | tostring))" as $who
				| (if (.version | text) and .version != "unspecified" then empty else "\($who): no version" end),
				  (if .licenses | licensed then empty else "\($who): no licence" end)
			  end)
	end' "${SBOM}"); then
	echo "sbom-check: ${SBOM}: not valid JSON" >&2
	exit 1
fi
if [ -n "${defects}" ]; then
	while IFS= read -r defect; do echo "sbom-check: ${SBOM}: ${defect}" >&2; done <<< "${defects}"
	exit 1
fi
echo "sbom-check: ${SBOM}: $(jq '.components | length' "${SBOM}") components, each with a version and a licence"
