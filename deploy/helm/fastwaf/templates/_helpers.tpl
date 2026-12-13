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

{{- define "fastwaf.gatewayTlsMode" -}}
{{- $mode := .Values.tls.gateway.mode -}}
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

{{- define "fastwaf.gatewayTlsSecret" -}}
{{- if eq (include "fastwaf.gatewayTlsMode" .) "existingSecret" -}}
{{- .Values.tls.gateway.existingSecret -}}
{{- else -}}
fastwaf-dataplane-gateway-tls
{{- end -}}
{{- end -}}

{{- define "fastwaf.clusterDomain" -}}
{{- dig "dataPlane" "clusterDomain" "cluster.local" (.Values.controller.config | default dict) -}}
{{- end -}}

{{- define "fastwaf.gatewayTlsDnsNames" -}}
{{- $n := include "fastwaf.dataplaneName" . -}}
{{- toJson (list $n (printf "%s.%s" $n .Release.Namespace) (printf "%s.%s.svc" $n .Release.Namespace) (printf "%s.%s.svc.%s" $n .Release.Namespace (include "fastwaf.clusterDomain" .))) -}}
{{- end -}}

{{- define "fastwaf.gatewayClientNamespaces" -}}
{{- $out := list -}}
{{- range .Values.tls.gateway.clientSecretNamespaces -}}
{{- if ne . $.Release.Namespace -}}
{{- $out = append $out . -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- define "fastwaf.egBackend" -}}
{{- $g := .Values.tls.gateway -}}
{{- if $g.enabled -}}
{{- $b := toString $g.envoyGateway.backend -}}
{{- if and (has "grpc" $g.listeners) (or (eq $b "true") (and (eq $b "auto") (.Capabilities.APIVersions.Has "gateway.envoyproxy.io/v1alpha1/Backend"))) -}}
true
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.gatewayTlsDataplane" -}}
{{- $g := .Values.tls.gateway -}}
{{- $d := dict "enabled" true "certFile" "/etc/fastwaf/gateway-tls/tls.crt" "keyFile" "/etc/fastwaf/gateway-tls/tls.key" "listeners" $g.listeners -}}
{{- if ne $g.clientAuth "none" -}}
{{- $_ := set $d "clientCaFile" "/etc/fastwaf/gateway-tls/ca.crt" -}}
{{- $_ := set $d "clientAuth" $g.clientAuth -}}
{{- end -}}
{{- toJson $d -}}
{{- end -}}

{{- define "fastwaf.gatewayTlsController" -}}
{{- $g := .Values.tls.gateway -}}
{{- $d := dict "enabled" true "serverName" (include "fastwaf.dataplaneSan" .) "caSecret" (include "fastwaf.gatewayTlsSecret" .) "clientSecret" $g.clientSecretName "clientCertificate" (ne $g.clientAuth "none") "envoyGatewayBackend" (ternary (include "fastwaf.dataplaneName" .) "" (eq (include "fastwaf.egBackend" .) "true")) "istioMode" $g.istio.mode -}}
{{- toJson $d -}}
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
{{- if .Values.tls.gateway.enabled -}}
{{- $_ := set $forced.dataPlane "tls" (include "fastwaf.gatewayTlsController" . | fromJson) -}}
{{- end -}}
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
    "gateway" (ternary (include "fastwaf.gatewayTlsDataplane" . | fromJson) (dict "enabled" false) .Values.tls.gateway.enabled)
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
{{- $gw := .Values.tls.gateway -}}
{{- if $gw.enabled -}}
{{- $gwMode := include "fastwaf.gatewayTlsMode" . -}}
{{- $extra := include "fastwaf.gatewayClientNamespaces" . | fromJsonArray -}}
{{- if eq $gwMode "existingSecret" -}}
{{- if not $gw.existingSecret -}}
{{- fail "tls.gateway.mode existingSecret needs tls.gateway.existingSecret" -}}
{{- end -}}
{{- if $extra -}}
{{- fail "tls.gateway.clientSecretNamespaces is not used with mode existingSecret: create the client Secret in each namespace yourself" -}}
{{- end -}}
{{- end -}}
{{- if and (eq $gwMode "certManager") $extra (ne (dig "kind" "" $gw.certManager.issuerRef) "ClusterIssuer") -}}
{{- fail "tls.gateway.clientSecretNamespaces outside the release namespace need tls.gateway.certManager.issuerRef with kind ClusterIssuer (namespaced issuers cannot sign in other namespaces), or use mode helm" -}}
{{- end -}}
{{- if and (eq (toString $gw.envoyGateway.backend) "true") (not (has "grpc" $gw.listeners)) -}}
{{- fail "tls.gateway.envoyGateway.backend needs the grpc listener in tls.gateway.listeners" -}}
{{- end -}}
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
