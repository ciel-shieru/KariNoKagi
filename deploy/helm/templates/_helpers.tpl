{{/*
Shared DRY naming and label helpers for KariNoKagi Helm chart.
Delegates base fullname and labels directly to bjw-s-labs/common.
*/}}

{{- define "karinokagi.fullname" -}}
{{- include "bjw-s.common.lib.chart.names.fullname" . -}}
{{- end -}}

{{- define "karinokagi.labels" -}}
{{- include "bjw-s.common.lib.metadata.allLabels" . | trim -}}
{{- end -}}

{{- define "karinokagi.domainPrefix" -}}
{{- .Values.karinokagi.domainPrefix | default "karinokagi.jjgadgets.tech" -}}
{{- end -}}

{{- define "karinokagi.serviceAccountName" -}}
{{- $plainValues := mustMergeOverwrite (dict) .Values -}}
{{- $saName := dig "controllers" "karinokagi" "serviceAccount" "name" "" $plainValues -}}
{{- if $saName -}}
{{- tpl $saName . -}}
{{- else -}}
{{- $saID := dig "controllers" "karinokagi" "serviceAccount" "identifier" "karinokagi" $plainValues -}}
{{- $saCfg := dig "serviceAccount" $saID dict $plainValues -}}
{{- if $saCfg.forceRename -}}
{{- tpl ($saCfg.forceRename | toString) . | lower -}}
{{- else if $saCfg.nameOverride -}}
{{- tpl ($saCfg.nameOverride | toString) . | lower -}}
{{- else -}}
{{- include "karinokagi.fullname" . -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "karinokagi.mainServiceName" -}}
{{- include "karinokagi.fullname" . -}}
{{- end -}}

{{- define "karinokagi.peerServiceName" -}}
{{- printf "%s-peer" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.tlsSecretName" -}}
{{- if .Values.karinokagi.certManager.tlsSecretName -}}
{{- .Values.karinokagi.certManager.tlsSecretName -}}
{{- else -}}
{{- printf "%s-tls" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "karinokagi.selfSignedIssuerName" -}}
{{- printf "%s-selfsigned" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.caCertName" -}}
{{- printf "%s-ca" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.caSecretName" -}}
{{- printf "%s-ca-secret" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.caIssuerName" -}}
{{- printf "%s-ca-issuer" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.servingCertName" -}}
{{- printf "%s-serving-cert" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.webhookName" -}}
{{- printf "%s-pod-mutator" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.vapName" -}}
{{- printf "%s-pod-enrollment-guard" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
