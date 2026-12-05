{{/*
The f-cni-config keys the agent reads, the one list of them in the
chart: a key of .Values.config not named here is refused, so a typo
fails the install instead of being ignored by the agent.
*/}}
{{- define "f.configKeys" -}}
api-host api-port socket-lb nodeports nodeport-mode nodeport-acceleration masquerade cluster-cidrs masquerade6 routing encryption wireguard-port routes mtu ipv6 pod-cidr-pool pod-cidr-size proxy-healthz metrics-port metrics-address drop-events flow-records flow-sample flow-otlp-endpoint services-max dns-service dns-upstream fqdn-ttl-min fqdn-ttl-max log-level
{{- end }}

{{/*
What each f-cni-config key may hold: agent/f_agent/configspec.py's
chart_spec(), the agent's own table, word for word (deploy/tests/
test_helm_chart.py holds the two equal). A value the agent would refuse
fails the install or upgrade here, before any node rolls.
*/}}
{{- define "f.configSpec" -}}
{
  "api-host": {"pattern": "^[A-Za-z0-9.:_-]*$", "allowed": "an address or a name the node's resolver knows"},
  "api-port": {"pattern": "^[0-9]*$", "allowed": "a port from 1 to 65535", "min": 1, "max": 65535},
  "socket-lb": {"pattern": "^[01]?$", "allowed": "\"0\" or \"1\""},
  "nodeports": {"pattern": "^[01]?$", "allowed": "\"0\" or \"1\""},
  "nodeport-mode": {"pattern": "^(snat|dsr)?$", "allowed": "snat or dsr"},
  "nodeport-acceleration": {"pattern": "^(off|xdp)?$", "allowed": "off or xdp"},
  "masquerade": {"pattern": "^[01]?$", "allowed": "\"0\" or \"1\""},
  "cluster-cidrs": {"pattern": "^[0-9A-Fa-f.:/, ]*$", "allowed": "comma-separated address ranges (10.96.0.0/12,fd00::/108)"},
  "masquerade6": {"pattern": "^[01]?$", "allowed": "\"0\" or \"1\""},
  "routing": {"pattern": "^(native|tunnel)?$", "allowed": "native or tunnel"},
  "encryption": {"pattern": "^(none|wireguard)?$", "allowed": "none or wireguard"},
  "wireguard-port": {"pattern": "^[0-9]*$", "allowed": "a port from 1 to 65535", "min": 1, "max": 65535},
  "routes": {"pattern": "^[01]?$", "allowed": "\"0\" or \"1\""},
  "mtu": {"pattern": "^[0-9]*$", "allowed": "a number from 576 to 65535", "min": 576, "max": 65535},
  "ipv6": {"pattern": "^[01]?$", "allowed": "\"0\" or \"1\""},
  "pod-cidr-pool": {"pattern": "^[0-9./]*$", "allowed": "an IPv4 range (10.244.0.0/16)"},
  "pod-cidr-size": {"pattern": "^[0-9]*$", "allowed": "a prefix length from 1 to 30", "min": 1, "max": 30},
  "proxy-healthz": {"pattern": "^[0-9]*$", "allowed": "a port (0: off) from 0 to 65535", "min": 0, "max": 65535},
  "metrics-port": {"pattern": "^[0-9]*$", "allowed": "a port (0: off) from 0 to 65535", "min": 0, "max": 65535},
  "metrics-address": {"pattern": "^(node|[0-9A-Fa-f.:]+)?$", "allowed": "node or an address"},
  "drop-events": {"pattern": "^(?i:on|off|true|false|yes|no|[0-9]+)?$", "allowed": "on, off, or a rate a second from 1 to 1000000"},
  "flow-records": {"pattern": "^(?i:on|off|true|false|yes|no|[0-9]+)?$", "allowed": "on, off, or a rate a second from 1 to 1000000"},
  "flow-sample": {"pattern": "^[0-9]*$", "allowed": "a number from 1 to 1000000", "min": 1, "max": 1000000},
  "flow-otlp-endpoint": {"pattern": "^(https?://\\S+)?$", "allowed": "an http:// or https:// URL"},
  "services-max": {"pattern": "^[0-9]*$", "allowed": "a number from 1 to 1048576", "min": 1, "max": 1048576},
  "dns-service": {"pattern": "^([a-z0-9-]+/[a-z0-9.-]+)?$", "allowed": "namespace/name of a Service"},
  "dns-upstream": {"pattern": "^[0-9A-Fa-f.:/, ]*$", "allowed": "comma-separated addresses or prefixes"},
  "fqdn-ttl-min": {"pattern": "^[0-9]*$", "allowed": "seconds from 1 to 2147483647", "min": 1, "max": 2147483647},
  "fqdn-ttl-max": {"pattern": "^[0-9]*$", "allowed": "seconds from 1 to 2147483647", "min": 1, "max": 2147483647},
  "log-level": {"pattern": "^(trace|debug|info|warn|error)?$", "allowed": "trace, debug, info, warn or error"}
}
{{- end }}

{{/*
Fail on the first value of the dict given that f.configSpec refuses,
naming the key, the value and what it may hold. null and "" are the
default and always pass.
*/}}
{{- define "f.checkConfig" -}}
{{- $spec := include "f.configSpec" . | fromJson -}}
{{- range $k, $v := .config }}
{{- if and (hasKey $spec $k) (not (kindIs "invalid" $v)) }}
{{- $s := index $spec $k }}
{{- $t := toString $v }}
{{- $bad := printf "config.%s: %q is not %s" $k $t (index $s "allowed") }}
{{- if not (regexMatch (index $s "pattern") $t) }}
{{- fail $bad }}
{{- end }}
{{- if and (hasKey $s "min") (ne $t "") }}
{{- if or (lt (atoi $t) (int (index $s "min"))) (gt (atoi $t) (int (index $s "max"))) }}
{{- fail $bad }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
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
