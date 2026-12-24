{{- /* SPDX-License-Identifier: Apache-2.0 */ -}}

{{/* The components have fixed names in a fixed namespace: the tokens, the certificates and the
protected namespace list depend on them. */}}
{{- define "valence.checks" -}}
{{- if ne .Release.Namespace "valence-system" -}}
{{- fail "install the chart in namespace valence-system: helm install valence <chart> --namespace valence-system --create-namespace" -}}
{{- end -}}
{{- if .Values.inventoryOnly -}}
{{- if .Values.deepDiscovery.enabled -}}
{{- fail "deepDiscovery needs the credential agent, which inventoryOnly=true does not install: disable one of the two" -}}
{{- end -}}
{{- if and .Release.IsUpgrade (lookup "apps/v1" "DaemonSet" .Release.Namespace "valence-credential-agent") -}}
{{- fail "a full installation cannot change to inventoryOnly=true, because policies and csi.valence.isochore.github.io volumes can be in use: run helm uninstall, which checks that, and install again" -}}
{{- end -}}
{{- else -}}
{{- if not (semverCompare ">=1.36.0-0" .Capabilities.KubeVersion.Version) -}}
{{- /* CSI drivers get their service account tokens as secrets from Kubernetes 1.36. */ -}}
{{- fail (printf "the full installation needs Kubernetes 1.36 or later, and this cluster has %s: set inventoryOnly=true for the inventory without policies" .Capabilities.KubeVersion.Version) -}}
{{- end -}}
{{- if not .Values.cbom.ociRepository -}}
{{- fail "set cbom.ociRepository to host[:port]/path of an OCI registry, or inventoryOnly=true for the inventory without a registry" -}}
{{- end -}}
{{- $protected := include "valence.protectedNamespaces" . | fromJsonArray -}}
{{- range .Values.operator.namespaces -}}
{{- if has . $protected -}}
{{- fail (printf "operator.namespaces contains %s, which is a protected namespace: remove it from the list" .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The same list as in cmd/operator, plus the values that the operator gets as flags. */}}
{{- define "valence.protectedNamespaces" -}}
{{- $builtin := list "kube-system" "kube-public" "kube-node-lease" "valence-system" "cert-manager" "spire-system" "spire" "istio-system" "envoy-gateway-system" "gke-managed-system" -}}
{{- concat $builtin .Values.protectedNamespaces (list .Values.envoyGatewayNamespace) | uniq | toJson -}}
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
priorityClassName: valence-node
{{ include "valence.nodePlacement" . }}
{{- end -}}

{{/* (list $ .Values.<component>) */}}
{{- define "valence.nodePlacement" -}}
{{- $root := index . 0 -}}{{- $c := index . 1 -}}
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
