# Scan uploaded files

`fileScan` sends uploaded files to an antivirus scanner before the request reaches the backend. FastWAF does not bring a
scanner: it speaks to ClamAV, or to any product with an ICAP service (RFC 3507).

## Connect the scanner

The scanner is a setting of the installation, so a policy cannot choose where files go:

```yaml
fileScan:
  engine: clamav
  address: clamav.security.svc.cluster.local:3310
  timeoutSeconds: 10
networkPolicy:
  scanEgress:
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: security}
          podSelector:
            matchLabels: {app: clamav}
      ports:
        - {port: 3310, protocol: TCP}
```

For ICAP set `engine: icap`, the port (usually 1344) and the name of the service in `service`. The connection is not
encrypted, so keep the scanner in the cluster or on a trusted network.

Set the limits of ClamAV (`clamd.conf`) at least as high as the largest `maxBodyBytes` of your policies. It refuses files
above `StreamMaxLength`, but reports files above `MaxFileSize` and archives that unpack to more than `MaxScanSize` as
clean unless `AlertExceedsMax yes` is set.

One client address uses at most half of the simultaneous scans, so that its uploads do not hold up those of others.

## Turn it on

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata: {name: uploads, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: uploads}
  defaults:
    fileScan: {action: Block}
    bodyLimits:
      maxBodyBytes: 10Mi
      allowedContentTypes: ["multipart/form-data", "application/pdf", "image/*"]
```

A request with a finding is refused with the reason `file_scan`; the rule id is `file-scan.` and the scanner's name for
the finding. With `action: Log` it is only recorded. To try it, upload the harmless
[EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).

## What is scanned

- every file part of a `multipart/form-data` body, and parts without a file name that have a media type of their own;
- a body that is a file itself, such as `application/pdf` or `image/png`, SVG images included;
- a body that is called a form or lines of JSON and is not;
- XML that no [OpenAPI document](../getting-started/first-policy.md) of the route declares.

JSON and form bodies are data, not files; a file inside them, such as Base64 text, is not scanned. The same holds for gRPC
messages: bytes in their fields are not sent to the scanner. A request that
another rule refuses is not sent to the scanner. A compressed body is unpacked first; archives are the scanner's job. With
`decompression` set to `PassThrough` a compressed body, JSON included, counts as one without an answer.

Set `allowedContentTypes` to the types that the application takes: a client chooses the type it names.

## When there is no answer

If the scanner is down, too slow, or refuses a file, the `failureMode` of the policy decides: `FailClosed` answers 503,
`FailOpen` lets the request pass. A body above `maxBodyBytes` is not scanned either; its `oversizeAction` applies, so keep
`Block`.

With `bodyMode: Streamed` the backend receives the beginning of a file while the rest arrives. FastWAF holds back
only the end, and the backend sees a broken upload when something is found. Keep the default mode if the backend stores
files as they arrive.

Watch `fastwaf_file_scans_total`: a growing `failed` count means that uploads are refused or pass without a scan.
