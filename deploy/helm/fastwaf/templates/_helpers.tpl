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
{{- if $g.clientSans -}}
{{- $_ := set $d "clientSans" $g.clientSans -}}
{{- else if ne (include "fastwaf.gatewayTlsMode" .) "existingSecret" -}}
{{- $_ := set $d "clientSans" (list "fastwaf-gateway-client") -}}
{{- end -}}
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

{{- define "fastwaf.dataplaneOn" -}}
{{- if .Values.dataplane.enabled -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.gatewayOn" -}}
{{- $switch := include "fastwaf.switch" (dig "gateways" .kind "auto" .root.Values.controller.config) -}}
{{- if and .root.Values.dataplane.enabled (ne $switch "off") -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.drainSeconds" -}}
{{- dig "shutdown" "drainSeconds" 15 .Values.dataplane.config | int -}}
{{- end -}}

{{- define "fastwaf.routePatch" -}}
{{- $mode := dig "traefik" "routeAttachment" "manual" (.Values.controller.config | default dict) -}}
{{- if and (include "fastwaf.gatewayOn" (dict "root" . "kind" "traefik")) (or .Values.controller.allowRoutePatch (eq $mode "patch")) -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.dataPlaneDefaults" -}}
{{- $dp := .Values.dataplane.config | default dict -}}
{{- $out := dict -}}
{{- $eval := $dp.evaluation | default dict -}}
{{- if hasKey $eval "queueTimeoutMillis" -}}
{{- $_ := set $out "queueTimeoutMillis" (int64 $eval.queueTimeoutMillis) -}}
{{- end -}}
{{- if hasKey $eval "wallCeilingMillis" -}}
{{- $_ := set $out "wallCeilingMillis" (int64 $eval.wallCeilingMillis) -}}
{{- end -}}
{{- $audit := $dp.audit | default dict -}}
{{- if hasKey $audit "stdout" -}}
{{- $_ := set $out "auditStdout" $audit.stdout -}}
{{- end -}}
{{- if hasKey $audit "payloadEnvelopes" -}}
{{- $_ := set $out "auditPayloadEnvelopes" $audit.payloadEnvelopes -}}
{{- end -}}
{{- with $dp.clientIp -}}
{{- $_ := set $out "clientIpDefault" (omit . "gateways") -}}
{{- $_ := set $out "clientIpGateways" (.gateways | default dict) -}}
{{- end -}}
{{- toJson $out -}}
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
{{- $_ := set $forced.dataPlane "distributedRateLimits" (dict "sharedDataPlane" (and .Values.dataplane.enabled .Values.dataplane.distributedRateLimits.enabled) "gatewayProxies" (and .Values.gateway.enabled .Values.dataplane.distributedRateLimits.enabled)) -}}
{{- $_ := set $forced.dataPlane "geo" (dict "country" (not (empty .Values.geo.countryDatabase)) "network" (not (empty .Values.geo.networkDatabase))) -}}
{{- $_ := set $forced.dataPlane "webhookSecrets" .Values.webhooks.secrets -}}
{{- if .Values.fileScan.address -}}
{{- $_ := set $forced.dataPlane "fileScanSeconds" (int .Values.fileScan.timeoutSeconds) -}}
{{- end -}}
{{- $packsOn := and .Values.cvePacks.install (ne (include "fastwaf.switch" .Values.cvePacks.default) "off") -}}
{{- if .Values.tls.gateway.enabled -}}
{{- $_ := set $forced.dataPlane "tls" (include "fastwaf.gatewayTlsController" . | fromJson) -}}
{{- end -}}
{{- $packSource := ternary .Values.cvePacks.source "external" .Values.cvePacks.install -}}
{{- if not .Values.dataplane.enabled -}}
{{- $_ := set $forced "gateways" (dict "envoyGateway" "off" "kgateway" "off" "istio" "off" "traefik" "off") -}}
{{- end -}}
{{- $_ := set $forced "cvePacks" (dict "default" (ternary "on" "off" $packsOn) "source" $packSource "packs" .Values.cvePacks.packs) -}}
{{- if include "fastwaf.feedEnabled" . -}}
{{- $_ := set $forced.cvePacks "feed" (include "fastwaf.feedClient" . | fromJson) -}}
{{- end -}}
{{- $_ := set $forced "traefik" (dict "allowPatch" (eq (include "fastwaf.routePatch" .) "true")) -}}
{{- $_ := set $forced "dataPlaneDefaults" (include "fastwaf.dataPlaneDefaults" . | fromJson) -}}
{{- if eq .Values.edition "enterprise" -}}
{{- $_ := set $forced "license" (dict "secretName" (include "fastwaf.licenseSecretName" .) "key" .Values.license.key) -}}
{{- if .Values.payloadCapture.enabled -}}
{{- $keys := list -}}
{{- range .Values.payloadCapture.keys -}}
{{- $keys = append $keys (dict "publicKey" .publicKey "label" (.label | default "") "namespaces" (.namespaces | default list)) -}}
{{- end -}}
{{- $_ := set $forced "payloadCapture" (dict "keys" $keys "activeKey" .Values.payloadCapture.activeKey) -}}
{{- end -}}
{{- end -}}
{{- $cfg := mustMergeOverwrite (dict "logFormat" "json") $user $forced -}}
{{- toPrettyJson $cfg -}}
{{- end -}}

{{- define "fastwaf.valkeyConfig" -}}
{{- $v := .Values.dataplane.distributedRateLimits -}}
{{- $cfg := dict "url" $v.url "keyPrefix" $v.keyPrefix "timeoutMillis" (int $v.timeoutMillis) -}}
{{- with $v.username -}}{{- $_ := set $cfg "username" . -}}{{- end -}}
{{- if $v.passwordSecret.name -}}{{- $_ := set $cfg "passwordFile" "/etc/fastwaf/valkey/password" -}}{{- end -}}
{{- if $v.caSecret.name -}}{{- $_ := set $cfg "caFile" "/etc/fastwaf/valkey/ca.crt" -}}{{- end -}}
{{- if $v.keySecret.name -}}{{- $_ := set $cfg "keySecretFile" "/etc/fastwaf/valkey/key" -}}{{- end -}}
{{- toJson $cfg -}}
{{- end -}}

{{- define "fastwaf.valkeySecrets" -}}
{{- $v := .Values.dataplane.distributedRateLimits -}}
{{- if $v.enabled -}}
{{- $files := list (dict "from" $v.passwordSecret "path" "password") (dict "from" $v.caSecret "path" "ca.crt") (dict "from" $v.keySecret "path" "key") -}}
{{- range $files -}}
{{- if .from.name }}
- secret:
    name: {{ .from.name }}
    items:
      - key: {{ .from.key }}
        path: {{ .path }}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.geoEnabled" -}}
{{- $g := .Values.geo -}}
{{- if or $g.countryDatabase $g.networkDatabase -}}
{{- if not $g.volume -}}
{{- fail "geo.countryDatabase and geo.networkDatabase need geo.volume with the files" -}}
{{- end -}}
{{- if or (contains ".." $g.countryDatabase) (contains ".." $g.networkDatabase) -}}
{{- fail "geo.countryDatabase and geo.networkDatabase are paths inside geo.volume" -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{- define "fastwaf.pluginVolumeMounts" -}}
- name: challenge
  mountPath: /etc/fastwaf/challenge
  readOnly: true
{{- if include "fastwaf.geoEnabled" . }}
- name: geo
  mountPath: /etc/fastwaf/geo
  readOnly: true
{{- end }}
{{- range $i, $name := .Values.webhooks.secrets }}
- name: webhooks-{{ $i }}
  mountPath: /etc/fastwaf/webhooks/{{ $name }}
  readOnly: true
{{- end }}
{{- with .Values.siem.destinations }}
- name: entitlements
  mountPath: /etc/fastwaf/entitlements
  readOnly: true
{{- range . }}
{{- if .existingSecret }}
- name: siem-{{ .name | trunc 50 | trimSuffix "-" }}
  mountPath: /etc/fastwaf/siem/{{ .name }}
  readOnly: true
{{- end }}
{{- end }}
{{- end }}
{{- if include "fastwaf.consoleEnabled" . }}
- name: console-ca
  mountPath: /etc/fastwaf/console-ca
  readOnly: true
{{- end }}
{{- if include "fastwaf.valkeySecrets" . }}
- name: valkey
  mountPath: /etc/fastwaf/valkey
  readOnly: true
{{- end }}
{{- if include "fastwaf.otelTls" . }}
- name: otel-tls
  mountPath: /etc/fastwaf/otel-tls
  readOnly: true
{{- end }}
{{- end -}}

{{- define "fastwaf.pluginVolumes" -}}
- name: challenge
  secret:
    secretName: {{ .Values.challenge.existingSecret | default "fastwaf-challenge" | quote }}
    defaultMode: 0440
{{- if include "fastwaf.geoEnabled" . }}
- {{ merge (dict "name" "geo") .Values.geo.volume | toYaml | nindent 2 | trim }}
{{- end }}
{{- range $i, $name := .Values.webhooks.secrets }}
- name: webhooks-{{ $i }}
  secret:
    secretName: {{ $name | quote }}
    optional: true
    defaultMode: 0440
{{- end }}
{{- if include "fastwaf.otelTls" . }}
- name: otel-tls
  secret:
    secretName: {{ .Values.otel.tls.existingSecret | quote }}
    defaultMode: 0440
{{- end }}
{{- with include "fastwaf.valkeySecrets" . }}
- name: valkey
  projected:
    defaultMode: 0440
    sources:
      {{- . | trim | nindent 6 }}
{{- end }}
{{- with .Values.siem.destinations }}
- name: entitlements
  configMap:
    name: fastwaf-entitlements
    optional: true
    items:
      - key: summary.json
        path: summary.json
{{- range . }}
{{- if .existingSecret }}
- name: siem-{{ .name | trunc 50 | trimSuffix "-" }}
  secret:
    secretName: {{ .existingSecret | quote }}
    defaultMode: 0440
{{- end }}
{{- end }}
{{- end }}
{{- if include "fastwaf.consoleEnabled" . }}
- name: console-ca
  configMap:
    name: fastwaf-console-ca
    items:
      - key: ca.crt
        path: ca.crt
{{- end }}
{{- end -}}

{{- define "fastwaf.gatewayProxyConfig" -}}
{{- $cfg := include "fastwaf.dataplaneConfig" . | fromJson -}}
{{- $_ := set $cfg.tls "gateway" (dict "enabled" false) -}}
{{- toPrettyJson $cfg -}}
{{- end -}}

{{- define "fastwaf.gatewayProxyWaf" -}}
{{- $np := .Values.networkPolicy -}}
{{- $volumes := concat (list (dict "name" "config" "configMap" (dict "name" "fastwaf-gateway-proxy-config"))) (include "fastwaf.pluginVolumes" . | fromYamlArray) -}}
{{- $mounts := concat (list (dict "name" "config" "mountPath" "/etc/fastwaf/config" "readOnly" true)) (include "fastwaf.pluginVolumeMounts" . | fromYamlArray) -}}
{{- $waf := dict "configFile" "/etc/fastwaf/config/dataplane.yaml" "volumes" $volumes "volumeMounts" $mounts "podAnnotations" (dict "checksum/config" (include "fastwaf.gatewayProxyConfig" . | sha256sum)) -}}
{{- if include "fastwaf.consoleEnabled" . -}}
{{- $console := include "fastwaf.selectorLabels" (dict "root" . "component" "console") | fromYaml -}}
{{- $_ := set $waf "callers" (list (dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" .Values.console.namespace)) "podSelector" (dict "matchLabels" $console))) -}}
{{- end -}}
{{- with include "fastwaf.otelEnv" . | trim -}}
{{- $_ := set $waf "env" (fromYamlArray .) -}}
{{- end -}}
{{- $egress := concat ($np.otelEgress | default list) ($np.siemEgress | default list) ($np.valkeyEgress | default list) ($np.scanEgress | default list) -}}
{{- if $egress -}}
{{- $dns := dict "to" (list $np.dnsSelector) "ports" (list (dict "port" 53 "protocol" "UDP") (dict "port" 53 "protocol" "TCP")) -}}
{{- $_ := set $waf "egress" (prepend $egress $dns) -}}
{{- end -}}
{{- toJson $waf -}}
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
{{- if include "fastwaf.consoleEnabled" . -}}
{{- $_ := set $forced.tls.snapshot "console" (dict "caFile" "/etc/fastwaf/console-ca/ca.crt" "san" (include "fastwaf.consoleCollectorSan" .)) -}}
{{- $in := .Values.console.ingest -}}
{{- $stream := dict "enabled" true "perPodEventsPerSecond" (int $in.perPodEventsPerSecond) "ringBytes" (include "fastwaf.bytes" $in.ringBytes | int64) -}}
{{- $_ := set $forced "plugins" (dict "decision-stream" $stream) -}}
{{- end -}}
{{- with .Values.siem.destinations -}}
{{- $siem := dict "cluster" (include "fastwaf.siemCluster" $) "entitlementsFile" "/etc/fastwaf/entitlements/summary.json" "destinations" (include "fastwaf.siemDestinations" $ | fromJsonArray) -}}
{{- $_ := set $forced "plugins" (merge (dict "siem" $siem) ($forced.plugins | default dict)) -}}
{{- end -}}
{{- if .Values.dataplane.distributedRateLimits.enabled -}}
{{- $_ := set $forced "plugins" (mergeOverwrite (dict "valkey" (include "fastwaf.valkeyConfig" . | fromJson)) ($forced.plugins | default dict)) -}}
{{- end -}}
{{- if and (eq .Values.edition "enterprise") .Values.payloadCapture.enabled -}}
{{- if not .Values.payloadCapture.keys -}}
{{- fail "payloadCapture.enabled needs at least one key in payloadCapture.keys" -}}
{{- end -}}
{{- $keys := list -}}
{{- range .Values.payloadCapture.keys -}}
{{- $keys = append $keys (dict "publicKey" .publicKey "label" (.label | default "")) -}}
{{- end -}}
{{- $_ := set $forced "payloadCapture" (dict "enabled" true "keys" $keys "activeKey" .Values.payloadCapture.activeKey "perPodPerSecond" (int .Values.payloadCapture.perPodPerSecond)) -}}
{{- end -}}
{{- if .Values.fileScan.address -}}
{{- $f := .Values.fileScan -}}
{{- $_ := set $forced "fileScan" (dict "engine" $f.engine "address" $f.address "service" $f.service "timeoutSeconds" (int $f.timeoutSeconds) "maxConcurrent" (int $f.maxConcurrent)) -}}
{{- end -}}
{{- $_ := set $forced "challenge" (dict "keyFile" "/etc/fastwaf/challenge/key") -}}
{{- if include "fastwaf.geoEnabled" . -}}
{{- $geo := dict "reloadSeconds" (int .Values.geo.reloadSeconds) -}}
{{- with .Values.geo.countryDatabase -}}{{- $_ := set $geo "countryDatabase" (printf "/etc/fastwaf/geo/%s" .) -}}{{- end -}}
{{- with .Values.geo.networkDatabase -}}{{- $_ := set $geo "networkDatabase" (printf "/etc/fastwaf/geo/%s" .) -}}{{- end -}}
{{- $_ := set $forced "geo" $geo -}}
{{- end -}}
{{- if .Values.webhooks.secrets -}}
{{- $_ := set $forced "webhooks" (dict "directory" "/etc/fastwaf/webhooks") -}}
{{- end -}}
{{- $cfg := mustMergeOverwrite (dict "logFormat" "json") $user $forced -}}
{{- toPrettyJson $cfg -}}
{{- end -}}

{{- define "fastwaf.feedSwitch" -}}
{{- include "fastwaf.switch" .Values.feed.enabled -}}
{{- end -}}

{{- define "fastwaf.feedPacks" -}}
{{- $switch := include "fastwaf.feedSwitch" . -}}
{{- $ours := and .Values.cvePacks.install (eq (.Values.cvePacks.source | default "") "builtin") -}}
{{- if and .Values.feed.virtualPatches.enabled (or (eq $switch "on") (and (eq $switch "auto") $ours)) -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.feedEnabled" -}}
{{- $any := or (include "fastwaf.feedPacks" .) .Values.feed.ipReputation.enabled -}}
{{- $switch := include "fastwaf.feedSwitch" . -}}
{{- if and (eq $switch "on") (not $any) -}}
{{- fail "feed.enabled is true, but feed.virtualPatches and feed.ipReputation are both off" -}}
{{- end -}}
{{- if and $any (ne $switch "off") -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.feedPackSettings" -}}
{{- $packs := deepCopy (.Values.feed.virtualPatches.packs | default dict) -}}
{{- if and .Values.cvePacks.install (eq (.Values.cvePacks.source | default "") "builtin") -}}
{{- range $name, $s := .Values.cvePacks.packs -}}
{{- $p := get $packs $name | default dict -}}
{{- if eq (toString (get $s "enabled")) "false" -}}
{{- $_ := set $p "enabled" false -}}
{{- end -}}
{{- if and (eq (get $s "action" | default "Block") "Log") (not (hasKey $p "action")) -}}
{{- $_ := set $p "action" "Log" -}}
{{- end -}}
{{- if $p -}}{{- $_ := set $packs $name $p -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson $packs -}}
{{- end -}}

{{- define "fastwaf.feedClient" -}}
{{- $packs := include "fastwaf.feedPackSettings" . | fromJson -}}
{{- $without := list -}}
{{- $pinned := dict -}}
{{- range $name, $s := $packs -}}
{{- if eq (toString (get $s "enabled")) "false" -}}{{- $without = append $without $name -}}{{- end -}}
{{- with get $s "version" -}}{{- $_ := set $pinned $name . -}}{{- end -}}
{{- end -}}
{{- toJson (dict "enabled" true "virtualPatches" (eq (include "fastwaf.feedPacks" .) "true") "without" $without "pinned" $pinned) -}}
{{- end -}}

{{- define "fastwaf.feedSchedule" -}}
{{- if .Values.feed.schedule -}}
{{- .Values.feed.schedule -}}
{{- else -}}
{{- $digits := regexFindAll "[0-9]" (printf "%s/%s" .Release.Namespace .Release.Name | sha256sum) -1 | join "" | trunc 9 -}}
{{- $slot := mod (printf "1%s" $digits | int64) 360 | int -}}
{{- $hour := div $slot 60 | int -}}
{{- printf "%d %d,%d,%d,%d * * *" (mod $slot 60) $hour (add $hour 6) (add $hour 12) (add $hour 18) -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.feedKey" -}}
{{- $key := .Values.feed.publicKey | default (.Files.Get "files/feed.pub") | trim -}}
{{- if not (contains "BEGIN PUBLIC KEY" $key) -}}
{{- fail "feed.publicKey must be the PEM public key the feed is signed with" -}}
{{- end -}}
{{- $key -}}
{{- end -}}

{{- define "fastwaf.feedEgress" -}}
{{- if .Values.networkPolicy.feedEgress -}}
{{- toYaml .Values.networkPolicy.feedEgress -}}
{{- else -}}
{{- $private := list "0.0.0.0/8" "10.0.0.0/8" "100.64.0.0/10" "127.0.0.0/8" "169.254.0.0/16" "172.16.0.0/12" "192.0.0.0/24" "192.0.2.0/24" "192.168.0.0/16" "198.18.0.0/15" "198.51.100.0/24" "203.0.113.0/24" "224.0.0.0/4" "240.0.0.0/4" -}}
{{- $to := list (dict "ipBlock" (dict "cidr" "0.0.0.0/0" "except" $private)) (dict "ipBlock" (dict "cidr" "2000::/3")) -}}
{{- range .Values.feed.source.allowedCIDRs -}}
{{- $to = append $to (dict "ipBlock" (dict "cidr" .)) -}}
{{- end -}}
{{- toYaml (list (dict "to" $to "ports" (list (dict "port" 443 "protocol" "TCP")))) -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.feedConfig" -}}
{{- $f := .Values.feed -}}
{{- if and (empty $f.source.url) (empty $f.source.oci) -}}
{{- fail "feed.source needs url or oci" -}}
{{- end -}}
{{- if and $f.source.customCa (not $f.source.existingSecret) -}}
{{- fail "feed.source.customCa needs feed.source.existingSecret" -}}
{{- end -}}
{{- $s := dict "allowedCIDRs" $f.source.allowedCIDRs -}}
{{- if $f.source.url -}}
{{- $_ := set $s "url" $f.source.url -}}
{{- else -}}
{{- $_ := set $s "oci" $f.source.oci -}}
{{- end -}}
{{- if $f.source.customCa -}}{{- $_ := set $s "caFile" "/etc/fastwaf/feed-source/ca.crt" -}}{{- end -}}
{{- if and $f.source.existingSecret $f.source.credentials -}}{{- $_ := set $s "credentialsDir" "/etc/fastwaf/feed-source" -}}{{- end -}}
{{- $ip := pick $f.ipReputation "enabled" "action" "except" -}}
{{- with $f.ipReputation.version -}}{{- $_ := set $ip "version" . -}}{{- end -}}
{{- $cfg := dict
  "namespace" .Release.Namespace
  "publicKeyFile" "/etc/fastwaf/feed/key.pub"
  "source" $s
  "stagingHours" (int $f.stagingHours)
  "virtualPatches" (dict "enabled" (eq (include "fastwaf.feedPacks" .) "true") "builtinFirst" (and .Values.cvePacks.install (eq (.Values.cvePacks.source | default "") "builtin")) "packs" (include "fastwaf.feedPackSettings" . | fromJson))
  "ipReputation" $ip -}}
{{- if $f.ipReputation.enabled -}}{{- $_ := set $cfg "entitlementsFile" "/etc/fastwaf/entitlements/summary.json" -}}{{- end -}}
{{- toYaml $cfg -}}
{{- end -}}

{{- define "fastwaf.siemCluster" -}}
{{- .Values.siem.clusterName | default .Values.console.clusterName -}}
{{- end -}}

{{- define "fastwaf.siemDestinations" -}}
{{- if ne .Values.edition "enterprise" -}}
{{- fail "siem.destinations needs edition: enterprise" -}}
{{- end -}}
{{- if not (include "fastwaf.siemCluster" .) -}}
{{- fail "siem.destinations needs siem.clusterName (or console.clusterName)" -}}
{{- end -}}
{{- $out := list -}}
{{- range .Values.siem.destinations -}}
{{- $dir := printf "/etc/fastwaf/siem/%s" .name -}}
{{- $d := pick . "name" "type" "endpoint" "format" "events" "clientIp" "index" -}}
{{- if .queueEvents -}}{{- $_ := set $d "queueEvents" (int .queueEvents) -}}{{- end -}}
{{- if .batchEvents -}}{{- $_ := set $d "batchEvents" (int .batchEvents) -}}{{- end -}}
{{- if and (or .customCa .clientCertificate (eq .type "splunkHec")) (not .existingSecret) -}}
{{- fail (printf "siem.destinations %s needs existingSecret" .name) -}}
{{- end -}}
{{- if and .existingSecret (ne .type "syslog") -}}{{- $_ := set $d "tokenFile" (printf "%s/token" $dir) -}}{{- end -}}
{{- if .customCa -}}{{- $_ := set $d "caFile" (printf "%s/ca.crt" $dir) -}}{{- end -}}
{{- if .clientCertificate -}}
{{- $_ := set $d "clientCertFile" (printf "%s/tls.crt" $dir) -}}
{{- $_ := set $d "clientKeyFile" (printf "%s/tls.key" $dir) -}}
{{- end -}}
{{- $out = append $out $d -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- define "fastwaf.bytes" -}}
{{- if kindIs "string" . -}}
{{- $m := regexFindAll "^([0-9]+)(Ki|Mi|Gi)?$" . 1 -}}
{{- if not $m -}}
{{- fail (printf "%s is not a byte size (an integer, optionally with Ki, Mi or Gi)" .) -}}
{{- end -}}
{{- $n := regexFind "^[0-9]+" . | int64 -}}
{{- $unit := trimPrefix (toString $n) . -}}
{{- $mul := get (dict "" 1 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824) $unit -}}
{{- mul $n $mul -}}
{{- else -}}
{{- . | int64 -}}
{{- end -}}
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

{{- define "fastwaf.validateDataPlaneOff" -}}
{{- if not .Values.dataplane.enabled -}}
{{- if not .Values.gateway.enabled -}}
{{- fail "dataplane.enabled=false needs gateway.enabled=true: without the shared data plane only FastWAF's own Gateways are served" -}}
{{- end -}}
{{- if .Values.tls.gateway.enabled -}}
{{- fail "tls.gateway.enabled needs dataplane.enabled=true: it is the TLS of the data-plane listeners" -}}
{{- end -}}
{{- if .Values.controller.allowRoutePatch -}}
{{- fail "controller.allowRoutePatch needs dataplane.enabled=true: patched routes send traffic to the data plane" -}}
{{- end -}}
{{- $cfg := .Values.controller.config | default dict -}}
{{- range $kind := list "envoyGateway" "kgateway" "istio" "traefik" -}}
{{- if eq (include "fastwaf.switch" (dig "gateways" $kind "auto" $cfg)) "on" -}}
{{- fail (printf "controller.config.gateways.%s=on needs dataplane.enabled=true: the integration sends traffic to the data plane" $kind) -}}
{{- end -}}
{{- end -}}
{{- if eq (dig "traefik" "routeAttachment" "manual" $cfg) "patch" -}}
{{- fail "controller.config.traefik.routeAttachment=patch needs dataplane.enabled=true: patched routes send traffic to the data plane" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.validateGateway" -}}
{{- $g := .Values.gateway -}}
{{- if not $g.namespaces -}}
{{- fail "gateway.namespaces must list the namespaces whose Gateways may reference certificate Secrets" -}}
{{- end -}}
{{- $lim := $g.proxy.limits -}}
{{- $max := $g.proxy.limitMaxima -}}
{{- if gt (int $lim.maxConnectionsPerSource) (int $lim.maxConnections) -}}
{{- fail "gateway.proxy.limits.maxConnectionsPerSource must not exceed maxConnections" -}}
{{- end -}}
{{- if gt (int $lim.udpMaxSessionsPerSource) (int $lim.udpMaxSessions) -}}
{{- fail "gateway.proxy.limits.udpMaxSessionsPerSource must not exceed udpMaxSessions" -}}
{{- end -}}
{{- if gt (int $lim.udpMaxUnconfirmedSessions) (int $lim.udpMaxSessions) -}}
{{- fail "gateway.proxy.limits.udpMaxUnconfirmedSessions must not exceed udpMaxSessions" -}}
{{- end -}}
{{- range $k := list "maxConnections" "maxConnectionsPerSource" "socketBufferBytes" "maxSilentConnectionsPerSource" "maxMemoryPercentPerSource" "udpMaxUnconfirmedSessions" "udpMaxSessions" "udpMaxSessionsPerSource" "udpIdleTimeoutMs" -}}
{{- if gt (int (index $lim $k)) (int (index $max $k)) -}}
{{- fail (printf "gateway.proxy.limits.%s must not exceed gateway.proxy.limitMaxima.%s" $k $k) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.gatewayControllerArgs" -}}
{{- $g := .Values.gateway -}}
{{- $lim := $g.proxy.limits -}}
- gateway
- controller
- --class-name={{ $g.className }}
- --replicas={{ $g.proxy.replicas }}
- --service-type={{ $g.proxy.serviceType }}
- --max-connections={{ int $lim.maxConnections }}
- --max-connections-per-source={{ int $lim.maxConnectionsPerSource }}
- --udp-max-sessions={{ int $lim.udpMaxSessions }}
- --udp-max-sessions-per-source={{ int $lim.udpMaxSessionsPerSource }}
- --udp-idle-timeout-ms={{ int $lim.udpIdleTimeoutMs }}
- --udp-max-unconfirmed-sessions={{ int $lim.udpMaxUnconfirmedSessions }}
- --socket-buffer-bytes={{ int $lim.socketBufferBytes }}
- --max-silent-connections-per-source={{ int $lim.maxSilentConnectionsPerSource }}
- --max-memory-percent-per-source={{ int $lim.maxMemoryPercentPerSource }}
{{- range (uniq $g.namespaces | sortAlpha) }}
- --gateway-namespace={{ . }}
{{- end }}
{{- end -}}

{{- define "fastwaf.gatewayControllerEnv" -}}
{{- $g := .Values.gateway -}}
{{- $ns := .Release.Namespace -}}
{{- $tn := $g.tenancy -}}
{{- $tenancy := dict "allNamespaces" $tn.allNamespaces "namespaces" (uniq ($tn.namespaces | default list) | sortAlpha) "maxGatewaysPerNamespace" (int $tn.maxGatewaysPerNamespace) "maxRoutesPerNamespace" (int $tn.maxRoutesPerNamespace) "maxBackendRefsPerRoute" (int $tn.maxBackendRefsPerRoute) "maxSnapshotObjects" (int $tn.maxSnapshotObjects) "allowUnmanagedEndpoints" $tn.allowUnmanagedEndpoints "proxyMaxima" (dict "replicas" (int $tn.proxyMaxima.replicas) "cpu" (toString $tn.proxyMaxima.cpu) "memory" (toString $tn.proxyMaxima.memory) "serviceTypes" (uniq $tn.proxyMaxima.serviceTypes | sortAlpha)) "identityProviderCIDRs" ($tn.identityProviderCIDRs | default list) -}}
{{- if $tn.namespaceSelector -}}
{{- $_ := set $tenancy "namespaceSelector" $tn.namespaceSelector -}}
{{- end -}}
{{- $maxima := dict -}}
{{- range $k, $v := $g.proxy.limitMaxima -}}
{{- $_ := set $maxima $k (int $v) -}}
{{- end -}}
{{- $pull := list -}}
{{- range .Values.imagePullSecrets -}}
{{- $pull = append $pull .name -}}
{{- end -}}
{{- $selector := include "fastwaf.selectorLabels" (dict "root" . "component" "controller") | fromYaml -}}
- name: FASTWAF_GATEWAY_PROXY_IMAGE
  value: {{ include "fastwaf.image" . | quote }}
- name: FASTWAF_GATEWAY_IMAGE_PULL_POLICY
  value: {{ .Values.image.pullPolicy | quote }}
- name: FASTWAF_GATEWAY_IMAGE_PULL_SECRETS
  value: {{ join "," $pull | quote }}
- name: FASTWAF_GATEWAY_CA_CERT
  value: /etc/fastwaf/gateway-ca/tls.crt
- name: FASTWAF_GATEWAY_CA_KEY
  value: /etc/fastwaf/gateway-ca/tls.key
- name: FASTWAF_GATEWAY_PROXY_CERT_DAYS
  value: {{ int $g.tls.proxyCertificates.validityDays | quote }}
- name: FASTWAF_GATEWAY_PROXY_CERT_RENEW_DAYS
  value: {{ int $g.tls.proxyCertificates.renewBeforeDays | quote }}
- name: FASTWAF_GATEWAY_TENANCY
  value: {{ toJson $tenancy | quote }}
- name: FASTWAF_GATEWAY_LIMIT_MAXIMA
  value: {{ toJson $maxima | quote }}
- name: FASTWAF_CONTROLLER_SAN
  value: {{ printf "fastwaf-gateway-controller.%s.svc" $ns | quote }}
- name: FASTWAF_GATEWAY_PROXY_SAN
  value: {{ printf "fastwaf-gateway-proxy.%s.svc" $ns | quote }}
- name: FASTWAF_GATEWAY_CONTROLLER_LABELS
  value: {{ toJson $selector | quote }}
- name: FASTWAF_GATEWAY_MONITORING_SELECTORS
  value: {{ toJson $g.networkPolicy.monitoringSelectors | quote }}
- name: FASTWAF_GATEWAY_DNS_SELECTOR
  value: {{ toJson .Values.networkPolicy.dnsSelector | quote }}
- name: FASTWAF_GATEWAY_PROXY_RESOURCES
  value: {{ toJson $g.proxy.resources | quote }}
- name: FASTWAF_GATEWAY_PROXY_WAF
  value: {{ include "fastwaf.gatewayProxyWaf" . | quote }}
- name: FASTWAF_GATEWAY_PROXY_SERVICE_ACCOUNT
  value: fastwaf-gateway-proxy
- name: FASTWAF_GATEWAY_PROXY_SCHEDULING
  value: {{ toJson (dict "nodeSelector" ($g.proxy.nodeSelector | default dict) "affinity" ($g.proxy.affinity | default dict) "tolerations" ($g.proxy.tolerations | default list)) | quote }}
{{- end -}}

{{- define "fastwaf.validate" -}}
{{- include "fastwaf.validateDataPlaneOff" . -}}
{{- if .Values.gateway.enabled -}}
{{- include "fastwaf.validateGateway" . -}}
{{- end -}}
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
{{- if and .Values.dataplane.enabled $as.enabled (gt (int $as.minReplicas) (int $as.maxReplicas)) -}}
{{- fail "dataplane.autoscaling.minReplicas must not exceed maxReplicas" -}}
{{- end -}}
{{- $ctl := .Values.controller.config | default dict -}}
{{- if and (dig "glueNamespaces" (list) $ctl) (not (dig "watchNamespaces" (list) $ctl)) -}}
{{- fail "controller.config.glueNamespaces needs controller.config.watchNamespaces" -}}
{{- end -}}
{{- if and .Values.fileScan.address .Values.networkPolicy.enabled (not .Values.networkPolicy.scanEgress) -}}
{{- fail "fileScan.address needs networkPolicy.scanEgress: the egress rules to the scanner" -}}
{{- end -}}
{{- $drl := .Values.dataplane.distributedRateLimits -}}
{{- if $drl.enabled -}}
{{- if ne .Values.edition "enterprise" -}}
{{- fail "dataplane.distributedRateLimits.enabled needs edition: enterprise" -}}
{{- end -}}
{{- if not $drl.url -}}
{{- fail "dataplane.distributedRateLimits.enabled needs dataplane.distributedRateLimits.url" -}}
{{- end -}}
{{- if not $drl.keySecret.name -}}
{{- fail "dataplane.distributedRateLimits.enabled needs dataplane.distributedRateLimits.keySecret" -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (not .Values.networkPolicy.valkeyEgress) -}}
{{- fail "dataplane.distributedRateLimits.enabled needs networkPolicy.valkeyEgress: the egress rules to the Valkey server" -}}
{{- end -}}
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
    resources: [fastwafpolicies, fastwafapispecs, fastwafrulesets]
    verbs: [get, list, watch]
  - apiGroups: [fastwaf.franshub.io]
    resources: [fastwafpolicies/status, fastwafapispecs/status, fastwafrulesets/status]
    verbs: [patch]
  {{- if .traefikPatch }}
  - apiGroups: [gateway.networking.k8s.io]
    resources: [httproutes]
    verbs: [patch]
  {{- end }}
{{- end }}

{{- define "fastwaf.consoleName" -}}fastwaf-console{{- end -}}

{{- define "fastwaf.consoleEnabled" -}}
{{- if and .Values.console.enabled (eq .Values.edition "enterprise") -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.consoleImage" -}}
{{- $c := .Values.console.image -}}
{{- if $c.tag -}}
{{- if $c.digest -}}
{{- printf "%s:%s@%s" .Values.image.enterpriseRepository $c.tag $c.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.enterpriseRepository $c.tag -}}
{{- end -}}
{{- else -}}
{{- include "fastwaf.image" . -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.consoleCollectorSan" -}}
{{- printf "fastwaf-console-collector.%s.svc" .Values.console.namespace -}}
{{- end -}}

{{- define "fastwaf.consoleTlsMode" -}}
{{- $mode := .Values.console.tls.mode -}}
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

{{- define "fastwaf.consoleCollectorSecret" -}}
{{- if eq (include "fastwaf.consoleTlsMode" .) "existing" -}}
{{- .Values.console.tls.existingSecret -}}
{{- else -}}
fastwaf-console-collector-tls
{{- end -}}
{{- end -}}

{{- define "fastwaf.helmLeaf" -}}
{{- /*
One chart-generated internal TLS leaf (tls.internal.mode helm): kept with lookup while valid,
otherwise a new CA and certificate. The result is memoised per render in .Values so that every
template that needs it (the Secret in tls-helm.yaml, the data-plane CA the console trusts)
sees the same material; without that the console cannot know the CA of a Secret that the same
release creates for the first time. Takes root, name, san and component; returns JSON with
crt, key, caCrt (base64) and notAfter (string).
*/ -}}
{{- $root := .root -}}
{{- if not (hasKey $root.Values "fastwafLeafCache") -}}
{{- $_ := set $root.Values "fastwafLeafCache" (dict) -}}
{{- end -}}
{{- $cache := index $root.Values "fastwafLeafCache" -}}
{{- if not (hasKey $cache .name) -}}
{{- $h := $root.Values.tls.internal.helm -}}
{{- $now := now | unixEpoch | int64 -}}
{{- $renewAt := add $now (mul (int $h.renewBeforeDays) 86400) -}}
{{- $s := lookup "v1" "Secret" $root.Release.Namespace .name | default dict -}}
{{- $d := $s.data | default dict -}}
{{- $ann := ($s.metadata | default dict).annotations | default dict -}}
{{- $notAfter := index $ann "fastwaf.franshub.io/not-after" | default "0" | int64 -}}
{{- $m := dict -}}
{{- if and (index $d "tls.crt") (index $d "tls.key") (index $d "ca.crt") (eq (index $ann "fastwaf.franshub.io/dns-names" | default "") .san) (eq (index $ann "fastwaf.franshub.io/ca-scope" | default "") .component) (gt $notAfter $renewAt) -}}
{{- $m = dict "crt" (index $d "tls.crt") "key" (index $d "tls.key") "caCrt" (index $d "ca.crt") "notAfter" (toString $notAfter) -}}
{{- else -}}
{{- $ca := genCAWithKey (printf "fastwaf-%s-ca" .component) (int $h.caValidityDays) (genPrivateKey "ecdsa") -}}
{{- $cert := genSignedCertWithKey .san nil (list .san) (int $h.certValidityDays) $ca (genPrivateKey "ecdsa") -}}
{{- $m = dict "crt" ($cert.Cert | b64enc) "key" ($cert.Key | b64enc) "caCrt" ($ca.Cert | b64enc) "notAfter" (toString (add $now (mul (int $h.certValidityDays) 86400))) -}}
{{- end -}}
{{- $_ := set $cache .name $m -}}
{{- end -}}
{{- toJson (index $cache .name) -}}
{{- end -}}

{{- define "fastwaf.gatewayLeaf" -}}
{{- /*
The controller certificate and the CA of the proxy certificates that the chart generates, memoised
per render like fastwaf.helmLeaf. Returns JSON with ctlCrt, ctlKey, ca, caKey (base64) and
notAfter.
*/ -}}
{{- if not (hasKey .Values "fastwafGatewayLeaf") -}}
{{- $ns := .Release.Namespace -}}
{{- $ctlSan := printf "fastwaf-gateway-controller.%s.svc" $ns -}}
{{- $h := .Values.gateway.tls.helm -}}
{{- $now := now | unixEpoch | int64 -}}
{{- $renewAt := add $now (mul (int $h.renewBeforeDays) 86400) -}}
{{- $c := lookup "v1" "Secret" $ns "fastwaf-gateway-controller-tls" | default dict -}}
{{- $a := lookup "v1" "Secret" $ns "fastwaf-gateway-mtls-ca" | default dict -}}
{{- $cd := $c.data | default dict -}}
{{- $ad := $a.data | default dict -}}
{{- $ann := ($c.metadata | default dict).annotations | default dict -}}
{{- $notAfter := index $ann "fastwaf.franshub.io/not-after" | default "0" | int64 -}}
{{- $m := dict -}}
{{- if and (index $cd "tls.crt") (index $cd "tls.key") (index $cd "ca.crt") (index $ad "tls.crt") (index $ad "tls.key") (eq (index $cd "ca.crt") (index $ad "tls.crt")) (gt $notAfter $renewAt) -}}
{{- $m = dict "ctlCrt" (index $cd "tls.crt") "ctlKey" (index $cd "tls.key") "ca" (index $ad "tls.crt") "caKey" (index $ad "tls.key") "notAfter" (toString $notAfter) -}}
{{- else -}}
{{- $ca := genCAWithKey "fastwaf-gateway-ca" (int $h.caValidityDays) (genPrivateKey "ecdsa") -}}
{{- $ctl := genSignedCertWithKey $ctlSan nil (list $ctlSan) (int $h.certValidityDays) $ca (genPrivateKey "ecdsa") -}}
{{- $m = dict "ctlCrt" ($ctl.Cert | b64enc) "ctlKey" ($ctl.Key | b64enc) "ca" ($ca.Cert | b64enc) "caKey" ($ca.Key | b64enc) "notAfter" (toString (add $now (mul (int $h.certValidityDays) 86400))) -}}
{{- end -}}
{{- $_ := set .Values "fastwafGatewayLeaf" $m -}}
{{- end -}}
{{- toJson .Values.fastwafGatewayLeaf -}}
{{- end -}}

{{- define "fastwaf.consoleGatewayCa" -}}
{{- if .Values.gateway.enabled -}}
{{- if .Values.console.tls.gatewayCaBundle -}}
{{- .Values.console.tls.gatewayCaBundle -}}
{{- else if .Values.gateway.tls.existingSecrets.ca -}}
{{- $s := lookup "v1" "Secret" .Release.Namespace .Values.gateway.tls.existingSecrets.ca | default dict -}}
{{- with index ($s.data | default dict) "tls.crt" -}}
{{- b64dec . -}}
{{- end -}}
{{- else -}}
{{- b64dec (include "fastwaf.gatewayLeaf" . | fromJson).ca -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.consoleDataPlaneCa" -}}
{{- if not .Values.dataplane.enabled -}}
{{- include "fastwaf.consoleGatewayCa" . -}}
{{- else if .Values.console.tls.dataPlaneCaBundle -}}
{{- .Values.console.tls.dataPlaneCaBundle -}}
{{- else if eq (include "fastwaf.tlsMode" .) "helm" -}}
{{- $m := include "fastwaf.helmLeaf" (dict "root" . "name" "fastwaf-dataplane-tls" "san" (include "fastwaf.dataplaneSan" .) "component" "dataplane") | fromJson -}}
{{- b64dec $m.caCrt -}}
{{- else -}}
{{- $s := lookup "v1" "Secret" .Release.Namespace (include "fastwaf.dataplaneTlsSecret" .) | default dict -}}
{{- $d := $s.data | default dict -}}
{{- with index $d "ca.crt" -}}
{{- b64dec . -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.consoleDbSecrets" -}}
{{- $db := .Values.console.database -}}
{{- if eq $db.mode "trial" -}}
{{- $s := $db.trial.existingSecret -}}
{{- toJson (dict "collector" $s "api" $s "maintenance" $s "owner" $s) -}}
{{- else -}}
{{- toJson $db.external.existingSecrets -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.consoleGreptime" -}}
{{- if eq .Values.console.database.events.engine "greptimedb" -}}true{{- end -}}
{{- end -}}

{{- define "fastwaf.consoleConfig" -}}
{{- $c := .Values.console -}}
{{- $db := $c.database -}}
{{- $user := deepCopy ($c.config | default dict) -}}
{{- $roles := list "collector" "api" "maintenance" -}}
{{- $creds := dict "collector" "/etc/fastwaf/db/collector" "api" "/etc/fastwaf/db/api" "maintenance" "/etc/fastwaf/db/maintenance" "migrations" "/etc/fastwaf/db/owner" -}}
{{- $database := dict -}}
{{- if eq $db.mode "trial" -}}
{{- $database = dict "host" (printf "fastwaf-console-db.%s.svc" $c.namespace) "port" 5432 "name" "fastwaf_console" "sslMode" "disable" -}}
{{- else -}}
{{- $database = dict "host" $db.external.host "port" (int $db.external.port) "name" $db.external.name "sslMode" $db.external.sslMode -}}
{{- if $db.external.caConfigMap -}}
{{- $_ := set $database "caFile" "/etc/fastwaf/db-ca/ca.crt" -}}
{{- end -}}
{{- end -}}
{{- $store := dict "database" $database "credentials" $creds "trial" (eq $db.mode "trial") -}}
{{- if include "fastwaf.consoleGreptime" . -}}
{{- $g := $db.events.greptimedb -}}
{{- $gt := dict "grpcEndpoint" $g.grpcEndpoint "sqlEndpoint" $g.sqlEndpoint "database" $g.database -}}
{{- if $g.tls.existingSecret -}}
{{- $_ := set $gt "tls" (dict "caFile" "/etc/fastwaf/greptimedb-tls/ca.crt" "certFile" "/etc/fastwaf/greptimedb-tls/tls.crt" "keyFile" "/etc/fastwaf/greptimedb-tls/tls.key") -}}
{{- end -}}
{{- if $g.existingSecrets.api -}}
{{- $_ := set $gt "credentials" (dict "collector" "/etc/fastwaf/greptimedb/collector" "api" "/etc/fastwaf/greptimedb/api" "maintenance" "/etc/fastwaf/greptimedb/maintenance" "migrations" "/etc/fastwaf/greptimedb/owner") -}}
{{- end -}}
{{- $_ := set $store "events" (dict "engine" "greptimedb" "greptimedb" $gt) -}}
{{- end -}}
{{- $selector := include "fastwaf.selectorLabels" (dict "root" . "component" "dataplane") | fromYaml -}}
{{- $events := dict "retentionDays" (int $c.events.retentionDays) "byteBudget" (int64 (default 0 $c.events.byteBudget)) "clientIp" $c.events.clientIp -}}
{{- if $c.events.maskKey.existingSecret -}}
{{- $_ := set $events "maskKeyFile" "/etc/fastwaf/mask-key/mask-key" -}}
{{- end -}}
{{- if .Values.payloadCapture.enabled -}}
{{- $active := .Values.payloadCapture.activeKey -}}
{{- $keys := list -}}
{{- range $i, $k := .Values.payloadCapture.keys -}}
{{- $kid := $k.publicKey | b64dec | sha256sum | trunc 16 -}}
{{- $keys = append $keys (dict "kid" $kid "label" (default "" $k.label) "active" (or (eq $kid $active) (and (not $active) (eq $i 0)))) -}}
{{- end -}}
{{- $_ := set $events "payloadKeys" $keys -}}
{{- end -}}
{{- $session := $c.session | default dict -}}
{{- $auth := dict "accessNamespace" $c.namespace "session" (dict "idleMinutes" (int (dig "idleMinutes" 30 $session)) "absoluteHours" (int (dig "absoluteHours" 8 $session))) -}}
{{- if $c.oidc.issuerUrl -}}
{{- $_ := set $auth "oidc" (dict "issuerUrl" $c.oidc.issuerUrl "clientId" $c.oidc.clientId "clientSecretFile" "/etc/fastwaf/oidc/client-secret") -}}
{{- end -}}
{{- if $c.staticTokens.existingSecret -}}
{{- $_ := set $auth "staticTokensFile" "/etc/fastwaf/tokens/tokens" -}}
{{- end -}}
{{- $tls := dict -}}
{{- if include "fastwaf.consoleDataPlaneCa" . -}}
{{- $_ := set $tls "collector" (dict "certFile" "/etc/fastwaf/console-tls/tls.crt" "keyFile" "/etc/fastwaf/console-tls/tls.key" "dataPlaneCaFile" "/etc/fastwaf/dataplane-ca/ca.crt") -}}
{{- end -}}
{{- $siem := list -}}
{{- range .Values.siem.destinations -}}
{{- $siem = append $siem (dict "name" .name "transport" .type "format" (.format | default "ecs") "sends" (list (.events | default "blocks")) "credentialsSecret" (.existingSecret | default "")) -}}
{{- end -}}
{{- $defaults := dict
  "logFormat" "json"
  "controller" (dict "mergeVersionCheck" true)
  "collector" (dict "globalEventsPerSecond" (int $c.ingest.globalEventsPerSecond) "payloadBytesPerMinute" (include "fastwaf.bytes" ($c.ingest.payloadBytesPerMinute | default "1Mi") | int64))
  "changes" (dict "git" (dict "requireProtectedBranch" $c.git.requireProtectedBranch "mappings" $c.git.mappings) "approvalValidHours" (int $c.changes.approvalValidHours) "approvalLoginMinutes" (int (dig "approvalLoginMinutes" 60 $c.changes)))
  "hub" (dict "staleAfterMinutes" (int $c.hub.staleAfterMinutes))
  "siem" (dict "destinations" $siem)
-}}
{{- $forced := dict
  "mode" (ternary "hub" "cluster" $c.hub.enabled)
  "clusterName" $c.clusterName
  "environment" $c.environment
  "listen" (dict "http" "0.0.0.0:8080" "admin" "0.0.0.0:9090")
  "dataPlane" (dict "namespace" .Release.Namespace "podSelector" $selector "portName" "snapshot" "expectedSan" (include "fastwaf.dataplaneSan" .))
  "controller" (dict "namespace" .Release.Namespace "entitlementsConfigMap" "fastwaf-entitlements")
  "store" $store
  "events" $events
  "auth" $auth
-}}
{{- if include "fastwaf.consoleGatewayCa" . -}}
{{- $proxies := dict "app.kubernetes.io/name" "fastwaf-gateway-proxy" "app.kubernetes.io/component" "gateway-proxy" -}}
{{- $_ := set $forced.dataPlane "gatewayProxies" (dict "podSelector" $proxies "sanBase" (printf "fastwaf-gateway-proxy.%s.svc" .Release.Namespace) "caFile" "/etc/fastwaf/dataplane-ca/gateway-ca.crt") -}}
{{- end -}}
{{- if $c.signing.existingSecret -}}
{{- $_ := set $forced "signing" (dict "keyFile" "/etc/fastwaf/signing/key.pem") -}}
{{- end -}}
{{- if $c.federation.hubUrl -}}
{{- $fed := dict "hubUrl" $c.federation.hubUrl "credentialFile" "/etc/fastwaf/hub/credential" "intervalSeconds" (int $c.federation.intervalSeconds) "events" $c.federation.events -}}
{{- if $c.federation.caConfigMap -}}
{{- $_ := set $fed "caFile" "/etc/fastwaf/hub-ca/ca.crt" -}}
{{- end -}}
{{- $_ := set $forced "federation" $fed -}}
{{- end -}}
{{- if $c.publicUrl -}}
{{- $_ := set $forced "publicUrl" $c.publicUrl -}}
{{- end -}}
{{- if $tls -}}
{{- $_ := set $forced "tls" $tls -}}
{{- end -}}
{{- $cfg := mustMergeOverwrite $defaults $user $forced -}}
{{- toPrettyJson $cfg -}}
{{- end -}}

{{- define "fastwaf.validateConsole" -}}
{{- $c := .Values.console -}}
{{- if $c.enabled -}}
{{- if ne .Values.edition "enterprise" -}}
{{- fail "console.enabled needs edition: enterprise (the console is a subcommand of the Enterprise image)" -}}
{{- end -}}
{{- if not $c.clusterName -}}
{{- fail "console.clusterName is required with console.enabled" -}}
{{- end -}}
{{- if eq $c.namespace .Release.Namespace -}}
{{- fail "console.namespace must differ from the release namespace (the console runs in its own namespace)" -}}
{{- end -}}
{{- if $c.image.tag -}}
{{- $want := regexFind "^[0-9]+\\.[0-9]+" .Chart.AppVersion -}}
{{- $got := regexFind "^v?[0-9]+\\.[0-9]+" $c.image.tag | trimPrefix "v" -}}
{{- if ne $want $got -}}
{{- fail (printf "console.image.tag %s must share major.minor %s with the chart appVersion %s" $c.image.tag $want .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}
{{- if and $c.image.digest (not $c.image.tag) -}}
{{- fail "console.image.digest needs console.image.tag" -}}
{{- end -}}
{{- if not (or $c.oidc.issuerUrl $c.staticTokens.existingSecret) -}}
{{- fail "console: set console.oidc (issuerUrl, clientId, existingSecret) or console.staticTokens.existingSecret, or nobody can sign in" -}}
{{- end -}}
{{- if $c.oidc.issuerUrl -}}
{{- if not (and $c.oidc.clientId $c.oidc.existingSecret $c.publicUrl) -}}
{{- fail "console.oidc.issuerUrl needs console.oidc.clientId, console.oidc.existingSecret and console.publicUrl" -}}
{{- end -}}
{{- end -}}
{{- if and $c.federation.hubUrl (not $c.federation.existingSecret) -}}
{{- fail "console.federation.hubUrl needs console.federation.existingSecret (a Secret with the key credential, issued by the hub)" -}}
{{- end -}}
{{- $db := $c.database -}}
{{- if eq $db.mode "trial" -}}
{{- if not $db.trial.existingSecret -}}
{{- fail "console.database.mode trial needs console.database.trial.existingSecret (keys username and password)" -}}
{{- end -}}
{{- if include "fastwaf.consoleGreptime" . -}}
{{- fail "console.database.mode trial supports only events.engine postgres (the trial database is PostgreSQL)" -}}
{{- end -}}
{{- else -}}
{{- if not $db.external.host -}}
{{- fail "console.database.external.host is required with console.database.mode external" -}}
{{- end -}}
{{- range $role := list "collector" "api" "maintenance" "owner" -}}
{{- if not (index $db.external.existingSecrets $role) -}}
{{- fail (printf "console.database.external.existingSecrets.%s is required (a Secret with username and password)" $role) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if include "fastwaf.consoleGreptime" . -}}
{{- $g := $db.events.greptimedb -}}
{{- if not (and $g.grpcEndpoint $g.sqlEndpoint) -}}
{{- fail "console.database.events.engine greptimedb needs greptimedb.grpcEndpoint and greptimedb.sqlEndpoint" -}}
{{- end -}}
{{- $set := 0 -}}
{{- range $role := list "collector" "api" "maintenance" "owner" -}}
{{- if index $g.existingSecrets $role -}}{{- $set = add1 $set -}}{{- end -}}
{{- end -}}
{{- if and (ne (int $set) 0) (ne (int $set) 4) -}}
{{- fail "console.database.events.greptimedb.existingSecrets: set all four logins or none (GreptimeDB without authentication)" -}}
{{- end -}}
{{- end -}}
{{- $tlsMode := include "fastwaf.consoleTlsMode" . -}}
{{- if eq $tlsMode "existing" -}}
{{- if not (and $c.tls.existingSecret $c.tls.caBundle) -}}
{{- fail "console.tls.mode existing needs console.tls.existingSecret and console.tls.caBundle" -}}
{{- end -}}
{{- end -}}
{{- if and $c.route.enabled (not $c.route.parentRefs) -}}
{{- fail "console.route.enabled needs console.route.parentRefs (the operator's Gateway)" -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (not $c.networkPolicy.ingressFrom) -}}
{{- fail "console.networkPolicy.ingressFrom must list the Gateway pods allowed to reach the console on 8080, or set networkPolicy.enabled=false" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.otelEnv" -}}
{{- $o := .Values.otel -}}
{{- if $o.endpoint }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ $o.endpoint | quote }}
- name: OTEL_EXPORTER_OTLP_PROTOCOL
  value: {{ $o.protocol | quote }}
{{- if not $o.traces }}
- name: OTEL_TRACES_EXPORTER
  value: none
{{- end }}
{{- if not $o.logs }}
- name: OTEL_LOGS_EXPORTER
  value: none
{{- end }}
{{- with $o.sampler }}
- name: OTEL_TRACES_SAMPLER
  value: {{ . | quote }}
{{- end }}
{{- with $o.samplerArg }}
- name: OTEL_TRACES_SAMPLER_ARG
  value: {{ . | quote }}
{{- end }}
{{- with $o.resourceAttributes }}
- name: OTEL_RESOURCE_ATTRIBUTES
  value: {{ . | quote }}
{{- end }}
{{- with $o.headers.existingSecret }}
- name: OTEL_EXPORTER_OTLP_HEADERS
  valueFrom:
    secretKeyRef:
      name: {{ . | quote }}
      key: {{ $o.headers.key | quote }}
{{- end }}
{{- if $o.tls.existingSecret }}
- name: OTEL_EXPORTER_OTLP_CERTIFICATE
  value: {{ printf "/etc/fastwaf/otel-tls/%s" $o.tls.caKey | quote }}
{{- if $o.tls.clientCertificate }}
- name: OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE
  value: /etc/fastwaf/otel-tls/tls.crt
- name: OTEL_EXPORTER_OTLP_CLIENT_KEY
  value: /etc/fastwaf/otel-tls/tls.key
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "fastwaf.otelTls" -}}
{{- and .Values.otel.endpoint .Values.otel.tls.existingSecret -}}
{{- end -}}
