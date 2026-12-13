{{- define "fastwaf.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "fastwaf.controllerName" -}}fastwaf-controller{{- end -}}
{{- define "fastwaf.dataplaneName" -}}fastwaf-dataplane{{- end -}}

{{- define "fastwaf.labels" -}}
helm.sh/chart: {{ include "fastwaf.chart" . }}
app.kubernetes.io/name: fastwaf
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: fastwaf
{{- end -}}

{{- define "fastwaf.selectorLabels" -}}
app.kubernetes.io/name: fastwaf
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "fastwaf.componentLabels" -}}
{{ include "fastwaf.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "fastwaf.image" -}}
{{- $repo := .Values.image.repository -}}
{{- if eq .Values.edition "enterprise" -}}
{{- $repo = .Values.image.enterpriseRepository -}}
{{- end -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- if .Values.image.digest -}}
{{- printf "%s:%s@%s" $repo $tag .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.controllerSan" -}}
{{- printf "%s.%s.svc" (include "fastwaf.controllerName" .) .Release.Namespace -}}
{{- end -}}

{{- define "fastwaf.dataplaneSan" -}}
{{- printf "%s.%s.svc" (include "fastwaf.dataplaneName" .) .Release.Namespace -}}
{{- end -}}

{{- define "fastwaf.licenseSecretName" -}}
{{- .Values.license.existingSecret | default "fastwaf-license" -}}
{{- end -}}

{{- define "fastwaf.tlsMode" -}}
{{- $mode := .Values.tls.internal.mode -}}
{{- if eq $mode "auto" -}}
{{- if .Capabilities.APIVersions.Has "cert-manager.io/v1/Certificate" -}}
certManager
{{- else -}}
helm
{{- end -}}
{{- else -}}
{{- $mode -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.controllerTlsSecret" -}}
{{- if eq (include "fastwaf.tlsMode" .) "existingSecrets" -}}
{{- .Values.tls.internal.existingSecrets.controller -}}
{{- else -}}
fastwaf-controller-tls
{{- end -}}
{{- end -}}

{{- define "fastwaf.dataplaneTlsSecret" -}}
{{- if eq (include "fastwaf.tlsMode" .) "existingSecrets" -}}
{{- .Values.tls.internal.existingSecrets.dataplane -}}
{{- else -}}
fastwaf-dataplane-tls
{{- end -}}
{{- end -}}

{{- define "fastwaf.leaseName" -}}
{{- dig "leaderElection" "leaseName" "fastwaf-controller" .Values.controller.config -}}
{{- end -}}

{{- define "fastwaf.fileRoot" -}}
{{- dig "sources" "fileRoot" "/etc/fastwaf/specs" .Values.controller.config -}}
{{- end -}}

{{- define "fastwaf.switch" -}}
{{- $v := toString . -}}
{{- if eq $v "true" -}}on{{- else if eq $v "false" -}}off{{- else -}}{{ $v }}{{- end -}}
{{- end -}}

{{- define "fastwaf.gatewayOn" -}}
{{- $switch := include "fastwaf.switch" (dig "gateways" .kind "auto" .root.Values.controller.config) -}}
{{- if ne $switch "off" -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.drainSeconds" -}}
{{- dig "shutdown" "drainSeconds" 15 .Values.dataplane.config | int -}}
{{- end -}}

{{- define "fastwaf.controllerConfig" -}}
{{- $user := deepCopy (.Values.controller.config | default dict) -}}
{{- if hasKey $user "gateways" -}}
{{- $gw := dict -}}
{{- range $k, $v := $user.gateways -}}
{{- $_ := set $gw $k (include "fastwaf.switch" $v) -}}
{{- end -}}
{{- $_ := set $user "gateways" $gw -}}
{{- end -}}
{{- $selector := include "fastwaf.selectorLabels" (dict "root" . "component" "dataplane") | fromYaml -}}
{{- $forced := dict
  "dataPlane" (dict "service" (include "fastwaf.dataplaneName" .) "podSelector" $selector "grpcPort" 9002 "httpPort" 8081 "snapshotPort" 9444 "adminPort" 9090)
  "listen" (dict "admin" "0.0.0.0:9090")
  "tls" (dict "snapshot" (dict "certFile" "/etc/fastwaf/tls/tls.crt" "keyFile" "/etc/fastwaf/tls/tls.key" "caFile" "/etc/fastwaf/peer-ca/ca.crt"))
-}}
{{- $packsOn := and .Values.cvePacks.install (ne (include "fastwaf.switch" .Values.cvePacks.default) "off") -}}
{{- $_ := set $forced "cvePacks" (dict "configMap" .Values.cvePacks.configMapName "default" (ternary "on" "off" $packsOn)) -}}
{{- if eq .Values.edition "enterprise" -}}
{{- $_ := set $forced "license" (dict "secretName" (include "fastwaf.licenseSecretName" .) "key" .Values.license.key) -}}
{{- end -}}
{{- $cfg := mustMergeOverwrite (dict "logFormat" "json") $user $forced -}}
{{- toPrettyJson $cfg -}}
{{- end -}}

{{- define "fastwaf.dataplaneConfig" -}}
{{- $user := deepCopy (.Values.dataplane.config | default dict) -}}
{{- $forced := dict
  "listen" (dict "grpc" "0.0.0.0:9002" "http" "0.0.0.0:8081" "snapshot" "0.0.0.0:9444" "admin" "0.0.0.0:9090")
  "tls" (dict
    "gateway" (dict "enabled" false)
    "snapshot" (dict "certFile" "/etc/fastwaf/tls/tls.crt" "keyFile" "/etc/fastwaf/tls/tls.key" "caFile" "/etc/fastwaf/peer-ca/ca.crt" "controllerSan" (include "fastwaf.controllerSan" .)))
  "snapshot" (dict "source" "sink")
-}}
{{- $cfg := mustMergeOverwrite (dict "logFormat" "json") $user $forced -}}
{{- toPrettyJson $cfg -}}
{{- end -}}

{{- define "fastwaf.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "fastwaf.containerSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "fastwaf.downwardEnv" -}}
- name: POD_NAME
  valueFrom:
    fieldRef:
      fieldPath: metadata.name
- name: POD_NAMESPACE
  valueFrom:
    fieldRef:
      fieldPath: metadata.namespace
- name: POD_UID
  valueFrom:
    fieldRef:
      fieldPath: metadata.uid
{{- end -}}

{{- define "fastwaf.topologySpread" -}}
{{- $c := index .root.Values .component -}}
{{- if $c.topologySpreadConstraints -}}
{{ toYaml $c.topologySpreadConstraints }}
{{- else -}}
- maxSkew: 1
  topologyKey: kubernetes.io/hostname
  whenUnsatisfiable: ScheduleAnyway
  matchLabelKeys:
    - pod-template-hash
  labelSelector:
    matchLabels:
      {{- include "fastwaf.selectorLabels" . | nindent 6 }}
- maxSkew: 1
  topologyKey: topology.kubernetes.io/zone
  whenUnsatisfiable: ScheduleAnyway
  matchLabelKeys:
    - pod-template-hash
  labelSelector:
    matchLabels:
      {{- include "fastwaf.selectorLabels" . | nindent 6 }}
{{- end -}}
{{- end -}}

{{- define "fastwaf.validate" -}}
{{- if .Values.tls.gateway.enabled -}}
{{- fail "tls.gateway.enabled: gateway TLS on 9002/8081 is not available in FastWAF 0.1" -}}
{{- end -}}
{{- if eq .Values.tls.internal.mode "existingSecrets" -}}
{{- if not (and .Values.tls.internal.existingSecrets.controller .Values.tls.internal.existingSecrets.dataplane) -}}
{{- fail "tls.internal.mode existingSecrets needs tls.internal.existingSecrets.controller and .dataplane" -}}
{{- end -}}
{{- end -}}
{{- $as := .Values.dataplane.autoscaling -}}
{{- if and $as.enabled (gt (int $as.minReplicas) (int $as.maxReplicas)) -}}
{{- fail "dataplane.autoscaling.minReplicas must not exceed maxReplicas" -}}
{{- end -}}
{{- $ctl := .Values.controller.config | default dict -}}
{{- if and (dig "glueNamespaces" (list) $ctl) (not (dig "watchNamespaces" (list) $ctl)) -}}
{{- fail "controller.config.glueNamespaces needs controller.config.watchNamespaces" -}}
{{- end -}}
{{- if and (ne .Values.edition "enterprise") .Values.license.existingSecret -}}
{{- fail "license.existingSecret is used only with edition: enterprise" -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.watchRules" }}
  - apiGroups: [gateway.networking.k8s.io]
    resources: [gateways, httproutes, grpcroutes]
    verbs: [get, list, watch]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [gateways/status]
    verbs: [patch]
  - apiGroups: [fastwaf.franshub.io]
    resources: [fastwafpolicies]
    verbs: [get, list, watch]
  - apiGroups: [fastwaf.franshub.io]
    resources: [fastwafpolicies/status]
    verbs: [patch]
  - apiGroups: [""]
    resources: [configmaps]
    verbs: [get, list, watch]
  {{- if .traefikPatch }}
  - apiGroups: [gateway.networking.k8s.io]
    resources: [httproutes]
    verbs: [patch]
  {{- end }}
{{- end }}
