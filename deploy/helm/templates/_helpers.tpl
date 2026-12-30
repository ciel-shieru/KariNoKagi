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

{{- define "karinokagi.selfSignedIssuerName" -}}
{{- printf "%s-selfsigned" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- /*
Isolated webhook 2-tier PKI chain (ADR 0013): shared selfsigned Issuer ->
<fullname>-webhook-root-ca (isCA) -> <fullname>-webhook-ca-issuer ->
<fullname>-webhook-serving-cert -> <fullname>-webhook-tls Secret.
The BYO override karinokagi.tls.webhook.secretName replaces the generated TLS
Secret name; the generated names deliberately avoid the stale shared P-256
<fullname>-tls / <fullname>-ca / <fullname>-ca-secret / <fullname>-serving-cert
objects of existing deployments (clean-rollout requirement).
*/ -}}
{{- define "karinokagi.webhookRootCAName" -}}
{{- printf "%s-webhook-root-ca" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.webhookCASecretName" -}}
{{- printf "%s-webhook-ca-secret" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.webhookCAIssuerName" -}}
{{- printf "%s-webhook-ca-issuer" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.webhookServingCertName" -}}
{{- printf "%s-webhook-serving-cert" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.webhookTLSName" -}}
{{- $byo := dig "tls" "webhook" "secretName" "" .Values.karinokagi -}}
{{- if $byo -}}
{{- $byo -}}
{{- else -}}
{{- printf "%s-webhook-tls" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- /*
Isolated peer 2-tier PKI chain (ADR 0013): shared selfsigned Issuer ->
<fullname>-peer-root-ca (isCA) -> <fullname>-peer-ca-issuer ->
<fullname>-peer-serving-cert -> <fullname>-peer-tls Secret.
The BYO override karinokagi.tls.peer.secretName replaces the generated TLS
Secret name.
*/ -}}
{{- define "karinokagi.peerRootCAName" -}}
{{- printf "%s-peer-root-ca" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.peerCASecretName" -}}
{{- printf "%s-peer-ca-secret" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.peerCAIssuerName" -}}
{{- printf "%s-peer-ca-issuer" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.peerServingCertName" -}}
{{- printf "%s-peer-serving-cert" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.peerTLSName" -}}
{{- $byo := dig "tls" "peer" "secretName" "" .Values.karinokagi -}}
{{- if $byo -}}
{{- $byo -}}
{{- else -}}
{{- printf "%s-peer-tls" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- /*
Shared privateKey spec fragment for every Certificate template (ADR 0013 /
plan Step 1.3, enforced for cert-manager v1.22): rotationPolicy Always, and
signatureAlgorithm/encoding never rendered (cert-manager v1.22 defaults).
MLDSA omits nothing else; ECDSA renders the operator-chosen size.
*/ -}}
{{- define "karinokagi.tlsPrivateKey" -}}
{{- $algo := dig "algorithm" "MLDSA" . -}}
{{- $size := dig "size" 0 . -}}
{{- if not $size -}}
{{- if eq $algo "ECDSA" -}}
{{- $size = 521 -}}
{{- else -}}
{{- $size = 87 -}}
{{- end -}}
{{- end -}}
algorithm: {{ $algo }}
size: {{ $size }}
rotationPolicy: Always
{{- end -}}

{{- define "karinokagi.webhookName" -}}
{{- printf "%s-pod-mutator" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "karinokagi.vapName" -}}
{{- printf "%s-pod-enrollment-guard" (include "karinokagi.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
