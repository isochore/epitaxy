{{- /* SPDX-License-Identifier: Apache-2.0 */ -}}

{{/* The components have fixed names in a fixed namespace: the tokens, the certificates and the
protected namespace list depend on them. */}}
{{- define "valence.checks" -}}
{{- if ne .Release.Namespace "valence-system" -}}
{{- fail "install the chart in namespace valence-system: helm install valence <chart> --namespace valence-system --create-namespace" -}}
{{- end -}}
{{- end -}}

{{- define "valence.labels" -}}
app.kubernetes.io/part-of: valence
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{/* (list $ .Values.<component>) */}}
{{- define "valence.image" -}}
{{- $root := index . 0 -}}{{- $c := index . 1 -}}
{{- $name := printf "%s/%s" $root.Values.image.registry $c.repository -}}
{{- if $c.digest -}}{{ $name }}@{{ $c.digest }}
{{- else -}}{{ $name }}:{{ $root.Values.image.tag | default $root.Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{/* Name of the internal CA. Another key algorithm gives another issuer name, so cert-manager
issues every certificate between the components again. */}}
{{- define "valence.internalCA" -}}
{{- if eq .Values.internalPKI.algorithm "ML-DSA-65" -}}valence-internal-ca-mldsa65{{- else -}}valence-internal-ca{{- end -}}
{{- end -}}

{{/* The restricted pod security standard. */}}
{{- define "valence.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "valence.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{/* (list $ .Values.<component> "<name>") */}}
{{- define "valence.replicatedScheduling" -}}
{{- $root := index . 0 -}}{{- $c := index . 1 -}}{{- $name := index . 2 -}}
priorityClassName: valence-control-plane
nodeSelector: {{- mergeOverwrite (dict "kubernetes.io/os" "linux") $c.nodeSelector | toYaml | nindent 2 }}
{{- with $c.tolerations }}
tolerations: {{- toYaml . | nindent 0 }}
{{- end }}
topologySpreadConstraints:
{{- range list "kubernetes.io/hostname" "topology.kubernetes.io/zone" }}
- maxSkew: 1
  topologyKey: {{ . }}
  whenUnsatisfiable: ScheduleAnyway
  labelSelector:
    matchLabels:
      app.kubernetes.io/name: {{ $name }}
{{- end }}
{{- with $root.Values.imagePullSecrets }}
imagePullSecrets: {{- toYaml . | nindent 0 }}
{{- end }}
{{- end -}}

{{- define "valence.nodeScheduling" -}}
{{- $root := index . 0 -}}{{- $c := index . 1 -}}
priorityClassName: valence-node
nodeSelector: {{- mergeOverwrite (dict "kubernetes.io/os" "linux") $c.nodeSelector | toYaml | nindent 2 }}
{{- with $c.tolerations }}
tolerations: {{- toYaml . | nindent 0 }}
{{- end }}
{{- with $root.Values.imagePullSecrets }}
imagePullSecrets: {{- toYaml . | nindent 0 }}
{{- end }}
{{- end -}}

{{- define "valence.otlpEnv" -}}
{{- with .Values.otlpEndpoint -}}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ . | quote }}
{{- end -}}
{{- end -}}

{{/* A projected token for one audience. */}}
{{- define "valence.tokenVolume" -}}
projected:
  sources:
  - serviceAccountToken:
      audience: {{ . }}
      expirationSeconds: 3600
      path: token
{{- end -}}
