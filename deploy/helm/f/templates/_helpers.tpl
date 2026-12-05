{{/*
The f-cni-config keys the agent reads, the one list of them in the
chart: a key of .Values.config not named here is refused, so a typo
fails the install instead of being ignored by the agent.
*/}}
{{- define "f.configKeys" -}}
api-host api-port socket-lb nodeports nodeport-mode nodeport-acceleration masquerade cluster-cidrs masquerade6 routing encryption wireguard-port routes mtu ipv6 pod-cidr-pool pod-cidr-size proxy-healthz metrics-port metrics-address drop-events flow-records flow-sample flow-otlp-endpoint services-max dns-service dns-upstream fqdn-ttl-min fqdn-ttl-max
{{- end }}

{{/* An image by digest when one is given, else by tag. */}}
{{- define "f.imageRef" -}}
{{- if .digest -}}
{{ .repository }}@{{ .digest }}
{{- else -}}
{{ .repository }}:{{ .tag | default .appVersion }}
{{- end -}}
{{- end }}

{{- define "f.image" -}}
{{ include "f.imageRef" (merge (dict "appVersion" .Chart.AppVersion) .Values.image) }}
{{- end }}

{{- define "f.compilerImage" -}}
{{ include "f.imageRef" (merge (dict "appVersion" .Chart.AppVersion) .Values.compilerImage) }}
{{- end }}

{{/* The agent's metrics port: the ConfigMap's, else 9890. */}}
{{- define "f.metricsPort" -}}
{{- $p := index .Values.config "metrics-port" -}}
{{- if kindIs "invalid" $p -}}9890{{- else -}}{{ $p | toString }}{{- end -}}
{{- end }}

{{- define "f.checkNamespace" -}}
{{- if ne .Release.Namespace "kube-system" -}}
{{- fail "f installs into kube-system (its DaemonSet is system-node-critical, and the agents keep the cluster's identities there): helm install ... --namespace kube-system" -}}
{{- end -}}
{{- end }}
