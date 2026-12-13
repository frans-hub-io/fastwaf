{{- define "fastwaf.autoscaling.selector" -}}
{{- $as := .Values.dataplane.autoscaling -}}
{{- if $as.selector -}}
{{- $as.selector -}}
{{- else -}}
{{- printf "namespace=\"%s\",pod=~\"%s-.+\"" .Release.Namespace (include "fastwaf.dataplaneName" .) -}}
{{- end -}}
{{- end -}}

{{- define "fastwaf.autoscaling.saturationQuery" -}}
{{- $s := include "fastwaf.autoscaling.selector" . -}}
{{- $w := .Values.dataplane.autoscaling.window -}}
{{- printf "sum(rate(fastwaf_busy_seconds_total{%s}[%s])) / avg(fastwaf_cpus{%s})" $s $w $s -}}
{{- end -}}

{{- define "fastwaf.autoscaling.admissionDelayQuery" -}}
{{- $as := .Values.dataplane.autoscaling -}}
{{- printf "histogram_quantile(%v, sum by (le) (rate(fastwaf_admission_delay_seconds_bucket{%s}[%s])))" $as.admissionDelay.quantile (include "fastwaf.autoscaling.selector" .) $as.window -}}
{{- end -}}

{{- define "fastwaf.autoscaling.wafTimeQuery" -}}
{{- $as := .Values.dataplane.autoscaling -}}
{{- printf "histogram_quantile(%v, sum by (le) (rate(fastwaf_request_duration_seconds_bucket{%s}[%s])))" $as.wafTime.quantile (include "fastwaf.autoscaling.selector" .) $as.window -}}
{{- end -}}

{{- define "fastwaf.autoscaling.requestsQuery" -}}
{{- $as := .Values.dataplane.autoscaling -}}
{{- printf "sum(rate(fastwaf_requests_total{%s}[%s]))" (include "fastwaf.autoscaling.selector" .) $as.window -}}
{{- end -}}

{{- define "fastwaf.autoscaling.milli" -}}
{{- printf "%dm" (round (mulf . 1000.0) 0 | int) -}}
{{- end -}}

{{- define "fastwaf.autoscaling.validate" -}}
{{- $as := .Values.dataplane.autoscaling -}}
{{- if $as.enabled -}}
{{- if and (eq $as.mode "cpu") (not $as.targetCPUUtilizationPercentage) (not $as.targetMemoryUtilizationPercentage) -}}
{{- fail "dataplane.autoscaling.mode cpu needs targetCPUUtilizationPercentage or targetMemoryUtilizationPercentage above 0" -}}
{{- end -}}
{{- if and (eq $as.mode "keda") (not $as.keda.serverAddress) -}}
{{- fail "dataplane.autoscaling.mode keda needs dataplane.autoscaling.keda.serverAddress (the Prometheus query endpoint KEDA reads)" -}}
{{- end -}}
{{- if and (ne $as.mode "keda") (or $as.wafTime.enabled $as.requestsPerPod.enabled) -}}
{{- fail "dataplane.autoscaling.wafTime and requestsPerPod are triggers of mode keda" -}}
{{- end -}}
{{- end -}}
{{- end -}}
