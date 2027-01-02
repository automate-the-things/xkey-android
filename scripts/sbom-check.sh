#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks the shape of a CycloneDX JSON SBOM: one valid JSON document, bomFormat
# CycloneDX, at least one component, and a version and a licence on every
# component, those nested inside another included. It does not judge the
# licences. Needs jq; `make sbom` runs it.
#   scripts/sbom-check.sh <sbom.json>
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <sbom.json>" >&2; exit 2; }
SBOM=$1
[ -f "${SBOM}" ] || { echo "sbom-check: ${SBOM}: no such file" >&2; exit 1; }

# One line per defect; jq itself fails on invalid JSON.
if ! defects=$(jq -rs '
	def text: type == "string" and test("\\S");
	def list: if type == "array" then . else [] end;
	# Absent, or good: a property that is null or of another type is not absent.
	def absent_or($key; good): (has($key) | not) or (.[$key] | good);
	def licensed: list | length > 0 and all(.[];
		type == "object" and (has("expression") or has("license"))
			and absent_or("expression"; text)
			and absent_or("license"; type == "object" and (has("id") or has("name"))
				and absent_or("id"; text) and absent_or("name"; text)));
	# Every component with its place: 0, or 0.2 for the third inside the first.
	def every($in): list | to_entries[] | "\($in)\(.key)" as $at
		| {at: $at, value}, (.value | select(type == "object") | .components | every("\($at)."));
	if length != 1 or (.[0] | type) != "object" then "not one JSON object"
	else .[0]
		| (if .bomFormat == "CycloneDX" then empty else "bomFormat is not CycloneDX" end),
		  (if (.components | list | length) > 0 then empty else "no components" end),
		  (.components | every("") | .at as $at | .value
			| if type != "object" then "component \($at): not an object"
			  else "component \($at) (\(.group // "" | tostring):\(.name // "" | tostring))" as $who
				| (if (.version | text) and .version != "unspecified" then empty else "\($who): no version" end),
				  (if .licenses | licensed then empty else "\($who): no licence" end),
				  (if absent_or("components"; type == "array") then empty else "\($who): components is not a list" end)
			  end)
	end' "${SBOM}"); then
	echo "sbom-check: ${SBOM}: not valid JSON" >&2
	exit 1
fi
if [ -n "${defects}" ]; then
	while IFS= read -r defect; do echo "sbom-check: ${SBOM}: ${defect}" >&2; done <<< "${defects}"
	exit 1
fi
echo "sbom-check: ${SBOM}: $(jq '[.components | recurse(.[].components | arrays) | length] | add' "${SBOM}") components, each with a version and a licence"
