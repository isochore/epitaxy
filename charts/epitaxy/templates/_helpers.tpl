{{- /* SPDX-License-Identifier: Apache-2.0 */ -}}

{{/* The components have fixed names in a fixed namespace: the tokens, the certificates and the
protected namespace list depend on them. */}}
{{- define "epitaxy.checks" -}}
{{- if ne .Release.Namespace "epitaxy-system" -}}
{{- fail "install the chart in namespace epitaxy-system: helm install epitaxy <chart> --namespace epitaxy-system --create-namespace" -}}
{{- end -}}
{{- if .Values.inventoryOnly -}}
{{- if .Values.deepDiscovery.enabled -}}
{{- fail "deepDiscovery needs the credential agent, which inventoryOnly=true does not install: disable one of the two" -}}
{{- end -}}
{{- if and .Release.IsUpgrade (lookup "apps/v1" "DaemonSet" .Release.Namespace "epitaxy-credential-agent") -}}
{{- fail "a full installation cannot change to inventoryOnly=true, because policies and csi.epitaxy.isochore.github.io volumes can be in use: run helm uninstall, which checks that, and install again" -}}
{{- end -}}
{{- else -}}
{{- if not (semverCompare ">=1.36.0-0" .Capabilities.KubeVersion.Version) -}}
{{- /* CSI drivers get their service account tokens as secrets from Kubernetes 1.36. */ -}}
{{- fail (printf "the full installation needs Kubernetes 1.36 or later, and this cluster has %s: set inventoryOnly=true for the inventory without policies" .Capabilities.KubeVersion.Version) -}}
{{- end -}}
{{- if not .Values.cbom.ociRepository -}}
{{- fail "set cbom.ociRepository to host[:port]/path of an OCI registry, or inventoryOnly=true for the inventory without a registry" -}}
{{- end -}}
{{- $protected := include "epitaxy.protectedNamespaces" . | fromJsonArray -}}
{{- range .Values.operator.namespaces -}}
{{- if has . $protected -}}
{{- fail (printf "operator.namespaces contains %s, which is a protected namespace: remove it from the list" .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The same list as in cmd/operator, plus the values that the operator gets as flags. */}}
{{- define "epitaxy.protectedNamespaces" -}}
{{- $builtin := list "kube-system" "kube-public" "kube-node-lease" "epitaxy-system" "cert-manager" "spire-system" "spire" "istio-system" "envoy-gateway-system" "gke-managed-system" -}}
{{- concat $builtin .Values.protectedNamespaces (list .Values.envoyGatewayNamespace) | uniq | toJson -}}
{{- end -}}

{{- define "epitaxy.labels" -}}
app.kubernetes.io/part-of: epitaxy
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{/* (list $ .Values.<component>) */}}
{{- define "epitaxy.image" -}}
{{- $root := index . 0 -}}{{- $c := index . 1 -}}
{{- $name := printf "%s/%s" $root.Values.image.registry $c.repository -}}
{{- if $c.digest -}}{{ $name }}@{{ $c.digest }}
{{- else -}}{{ $name }}:{{ $root.Values.image.tag | default $root.Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{/* Name of the internal CA. Another key algorithm gives another issuer name, so cert-manager
issues every certificate between the components again. */}}
{{- define "epitaxy.internalCA" -}}
{{- if eq .Values.internalPKI.algorithm "ML-DSA-65" -}}epitaxy-internal-ca-mldsa65{{- else -}}epitaxy-internal-ca{{- end -}}
{{- end -}}

{{/* The restricted pod security standard. */}}
{{- define "epitaxy.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "epitaxy.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{/* (list $ .Values.<component> "<name>") */}}
{{- define "epitaxy.replicatedScheduling" -}}
{{- $root := index . 0 -}}{{- $c := index . 1 -}}{{- $name := index . 2 -}}
priorityClassName: epitaxy-control-plane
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

{{- define "epitaxy.nodeScheduling" -}}
priorityClassName: epitaxy-node
{{ include "epitaxy.nodePlacement" . }}
{{- end -}}

{{/* (list $ .Values.<component>) */}}
{{- define "epitaxy.nodePlacement" -}}
{{- $root := index . 0 -}}{{- $c := index . 1 -}}
nodeSelector: {{- mergeOverwrite (dict "kubernetes.io/os" "linux") $c.nodeSelector | toYaml | nindent 2 }}
{{- with $c.tolerations }}
tolerations: {{- toYaml . | nindent 0 }}
{{- end }}
{{- with $root.Values.imagePullSecrets }}
imagePullSecrets: {{- toYaml . | nindent 0 }}
{{- end }}
{{- end -}}

{{- define "epitaxy.otlpEnv" -}}
{{- with .Values.otlpEndpoint -}}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ . | quote }}
{{- end -}}
{{- end -}}

{{/* A projected token for one audience. */}}
{{- define "epitaxy.tokenVolume" -}}
projected:
  sources:
  - serviceAccountToken:
      audience: {{ . }}
      expirationSeconds: 3600
      path: token
{{- end -}}
