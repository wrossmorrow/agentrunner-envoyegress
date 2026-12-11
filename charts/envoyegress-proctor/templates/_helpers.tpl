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
Common labels. Takes a dict: {"ctx": <root context>} plus an optional
"component" (defaults to "proctor"). The component is set HERE ONLY — call
sites must never append their own app.kubernetes.io/component line on top
of this include (duplicate YAML mapping keys; strict parsers like
kubeconform reject the render).

  include "envoyegress-proctor.labels" (dict "ctx" $)
  include "envoyegress-proctor.labels" (dict "ctx" $ "component" "admin")
*/}}
{{- define "envoyegress-proctor.labels" -}}
app.kubernetes.io/name: {{ include "envoyegress-proctor.name" .ctx }}
app.kubernetes.io/component: {{ default "proctor" .component }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/*
CA distribution job name (hook job + its RBAC).
*/}}
{{- define "envoyegress-proctor.caDistName" -}}
{{- printf "%s-ca-dist" (include "envoyegress-proctor.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}