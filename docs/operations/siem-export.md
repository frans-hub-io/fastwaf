# SIEM export (Enterprise)

Every data-plane pod can send its decisions to a SIEM: syslog over TLS, Splunk HTTP Event Collector, or any HTTPS
endpoint that takes a JSON array. It needs the Enterprise image and a license that grants `export.siem`.

```yaml
siem:
  clusterName: prod-eu-1
  destinations:
    - name: soc
      type: syslog
      endpoint: siem.example.com:6514
      existingSecret: siem-client
      customCa: true
      clientCertificate: true
    - name: splunk
      type: splunkHec
      endpoint: https://splunk.example.com:8088/services/collector/event
      format: ocsf
      existingSecret: siem-splunk
networkPolicy:
  siemEgress:
    - to:
        - ipBlock:
            cidr: 203.0.113.10/32
      ports:
        - port: 6514
          protocol: TCP
```

| Field | Default | |
|---|---|---|
| `name` | | lowercase letters, digits, dashes; the `destination` metric label |
| `type` | | `syslog`, `splunkHec`, `webhook` |
| `endpoint` | | `host:port` for syslog, an `https` URL otherwise; redirects are not followed |
| `format` | `ecs` | `ecs` (Elastic Common Schema 8.17) or `ocsf` (OCSF 1.3, class HTTP Activity with the security control profile) |
| `events` | `blocks` | `blocks`: blocks, and what monitor or shadow mode would have blocked; `all`: every audited decision |
| `clientIp` | `full` | `full`, `truncated` (/24 or /48 network), `none`; also applied where the address is part of the host, the path or the operation |
| `existingSecret` | | Secret in the release namespace: `token` for `splunkHec` (required) and `webhook` (sent as a bearer token), `ca.crt` with `customCa`, `tls.crt` and `tls.key` with `clientCertificate` |
| `customCa` | `false` | trust only the CA in the Secret instead of the public roots |
| `clientCertificate` | `false` | syslog: present the client certificate in the Secret |
| `index` | | Splunk index; empty uses the default of the token |
| `queueEvents` | `10000` | events a pod keeps waiting for this destination |
| `batchEvents` | `100` | events per request |

The shared data plane and the proxies of FastWAF's own Gateways export with the same settings.

## What is sent

Time, FastWAF request id, action and enforcement, block status, reason, score and threshold, policy and its digest, route
binding, method, host, path without the query, client address as configured, OpenAPI operation, body size, WAF time, the
matched rules (id, family, severity, part of the request) and the rule set versions.

Never sent: header values, cookies and their names, query strings, bodies, matched text, field names, encrypted payload
snippets. The exporter copies a fixed list of fields; what is not on the list cannot leave the pod.

Characters of a request that end a line or start a terminal sequence, such as U+0085 and U+2028, are written as
`\u0085` and `\u2028`.

- **Syslog** is RFC 5424 with octet counting (RFC 5425), facility 13, `APP-NAME` `fastwaf`, `MSGID` `decision`, severity
  4 for blocks, 5 for would-be blocks, 6 otherwise. The message is the JSON event.
- **Splunk** events have the source `fastwaf` and the source type `fastwaf:ecs` or `fastwaf:ocsf`.

## Delivery

Requests never wait for a SIEM. An event is offered to a bounded queue per destination; when the queue is full, the
event is dropped for that destination and counted. A batch that fails is retried with pauses of 1 to 60 seconds until it
is accepted, and only a batch whose content the receiver refuses (`400`, `413`, `415`, `422`, ...) is dropped. Tokens
and certificates are read again after a failure, so a rotated Secret needs no restart. On shutdown a pod sends what is
queued until its drain period ends.

Delivery is at least once: when an answer is lost, the batch is sent again, so deduplicate by request id. Syslog has no
acknowledgement; events written just before a connection breaks can be lost. The
[audit log](../reference/audit-log.md) on stdout stays the complete record.

| Metric | |
|---|---|
| `fastwaf_siem_events_sent_total{destination}` | accepted events |
| `fastwaf_siem_events_dropped_total{destination,reason}` | `queue_full`, `rejected`, `shutdown`; also in `fastwaf_audit_dropped_total{exporter="siem"}` |
| `fastwaf_siem_failures_total{destination}` | failed attempts |
| `fastwaf_siem_queue_events{destination}` | events waiting |
| `fastwaf_siem_last_success_timestamp_seconds{destination}` | last accepted batch |

Alert on any increase of dropped events and on a queue that does not drain. When the license stops granting
`export.siem`, export pauses with a warning in the log, and resumes by itself.
