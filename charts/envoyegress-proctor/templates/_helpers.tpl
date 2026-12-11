{{/*
Chart name helper: base resource name. Defaults to the reference-manifest
name (deploy/proctor-deployment.yaml et al.) so a default render mirrors
the settled deploy/ manifests; override with nameOverride.
*/}}
{{- define "envoyegress-proctor.name" -}}
{{- default "agentrunner-envoyegress" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels — must match deploy/manifests semantics: the NetworkPolicy
podSelector and the Service selector select on app.kubernetes.io/name only.
*/}}
{{- define "envoyegress-proctor.selectorLabels" -}}
app.kubernetes.io/name: {{ include "envoyegress-proctor.name" . }}
{{- end -}}

{{/*
Common labels.
*/}}
{{- define "envoyegress-proctor.labels" -}}
app.kubernetes.io/name: {{ include "envoyegress-proctor.name" . }}
app.kubernetes.io/component: proctor
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/*
CA distribution job name (hook job + its RBAC).
*/}}
{{- define "envoyegress-proctor.caDistName" -}}
{{- printf "%s-ca-dist" (include "envoyegress-proctor.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}