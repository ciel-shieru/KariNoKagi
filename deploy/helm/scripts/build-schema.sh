#!/usr/bin/env bash
set -euo pipefail

# Deterministically composes deploy/helm/values.schema.json by resolving the
# pinned bjw-s-labs/common $ref in values.karinokagi.schema.json from the
# Chart.lock-verified charts/common-*.tgz tarball into internal #/$defs/common.
#
# Required because Helm v4.3.3+ and v3.22.2+ (GHSA-93vf-7wpc-3qjq) permanently
# block external http(s):// and file:// $ref resolution during lint/template/install.

chart_dir="${1:-deploy/helm}"
src_schema="${chart_dir}/values.karinokagi.schema.json"
out_schema="${chart_dir}/values.schema.json"

if [[ ! -f "${src_schema}" ]]; then
  echo "error: source schema not found: ${src_schema}" >&2
  exit 1
fi

common_tgz=""
for candidate in "${chart_dir}"/charts/common-*.tgz; do
  if [[ -f "${candidate}" ]]; then
    if [[ -n "${common_tgz}" ]]; then
      echo "error: multiple common library tarballs found under ${chart_dir}/charts" >&2
      exit 1
    fi
    common_tgz="${candidate}"
  fi
done

if [[ -z "${common_tgz}" ]]; then
  echo "error: common library tarball not found in ${chart_dir}/charts; run 'helm dependency build ${chart_dir}' first" >&2
  exit 1
fi

expected_ref="$(jq -er '.allOf[0]."$ref"' "${src_schema}")"

tmp_common="$(mktemp)"
tmp_out="$(mktemp)"
trap 'rm -f "${tmp_common}" "${tmp_out}"' EXIT

tar -xOzf "${common_tgz}" common/values.schema.json > "${tmp_common}"
actual_id="$(jq -er '."$id"' "${tmp_common}")"

if [[ "${actual_id}" != "${expected_ref}" ]]; then
  echo "error: common schema \$id mismatch: got '${actual_id}', expected '${expected_ref}'" >&2
  exit 1
fi

jq --slurpfile common "${tmp_common}" '
  .allOf = [{"$ref": "#/$defs/common"}]
  | ."$defs" = ((."$defs" // {}) + {common: ($common[0] | del(."$schema", ."$id"))})
' "${src_schema}" > "${tmp_out}"

chmod 0644 "${tmp_out}"
mv "${tmp_out}" "${out_schema}"
