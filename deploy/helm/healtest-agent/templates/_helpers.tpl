{{/*
Expand the name of the chart.
*/}}
{{- define "healtest-agent.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "healtest-agent.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "healtest-agent.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "healtest-agent.labels" -}}
helm.sh/chart: {{ include "healtest-agent.chart" . }}
{{ include "healtest-agent.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "healtest-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "healtest-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use.
*/}}
{{- define "healtest-agent.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "healtest-agent.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Fail-fast safety validation for kubernetes.targetNamespaces:
- Unconditionally forbids kube-system, kube-public, and kube-node-lease.
- Requires at least one explicit namespace unless rbac.clusterWide=true is explicitly set.
*/}}
{{- define "healtest-agent.validateNamespaces" -}}
{{- $protected := list "kube-system" "kube-public" "kube-node-lease" -}}
{{- $targets := .Values.kubernetes.targetNamespaces | default (list) -}}
{{- $nonEmpty := list -}}
{{- range $raw := $targets -}}
{{- $ns := lower (trim (toString $raw)) -}}
{{- if ne $ns "" -}}
{{- if has $ns $protected -}}
{{- fail (printf "Safety error: refusing to grant HealTest fault permissions in protected namespace %q (kube-system, kube-public, and kube-node-lease are unconditionally forbidden)." $ns) -}}
{{- end -}}
{{- $nonEmpty = append $nonEmpty $ns -}}
{{- end -}}
{{- end -}}
{{- if and (eq (len $nonEmpty) 0) (not .Values.rbac.clusterWide) -}}
{{- fail "Safety error: kubernetes.targetNamespaces must contain at least one explicit target namespace unless rbac.clusterWide=true is explicitly enabled." -}}
{{- end -}}
{{- end }}

{{/*
Return deduplicated, non-empty, lowercase target namespaces as a comma-separated string.
*/}}
{{- define "healtest-agent.allowedNamespacesCSV" -}}
{{- $clean := list -}}
{{- range $raw := (.Values.kubernetes.targetNamespaces | default (list)) -}}
{{- $ns := lower (trim (toString $raw)) -}}
{{- if and (ne $ns "") (not (has $ns $clean)) -}}
{{- $clean = append $clean $ns -}}
{{- end -}}
{{- end -}}
{{- join "," $clean -}}
{{- end }}
