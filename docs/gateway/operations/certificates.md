# Certificates

## Listener certificates

A `TLS` listener in `Terminate` mode needs `certificateRefs` to `kubernetes.io/tls` Secrets:

- **Same namespace only.** The Secret must be in the Gateway's namespace. A reference to another namespace gets
  `ResolvedRefs=False` with reason `RefNotPermitted`, even when a `ReferenceGrant` would allow it.
- **Listed namespaces only.** The controller reads Secrets only in `gateway.namespaces`; a Gateway elsewhere gets
  `InvalidCertificateRef`. Add the namespace to the chart values to allow it.
- **Checked before use.** The Secret must be at most 64 KiB, parse as PEM, and its key must match the first
  certificate. Otherwise the listener gets `InvalidCertificateRef` and the Gateway a Warning event; the message names
  the problem, never key material.
- Several `certificateRefs` are chosen per handshake by matching the client's SNI against each certificate's DNS
  names.

`Passthrough` listeners need no certificate: the proxy reads the SNI from the client hello and forwards the encrypted
stream to the backend that the matching `TLSRoute` names.

## Rotation

Update the Secret (cert-manager does this for you). The controller picks the change up from its watch and pushes a
new snapshot:

- new handshakes use the new certificate;
- open connections keep the certificate they negotiated;
- `fastwaf_gw_cert_not_after_seconds{listener}` shows the new expiry.

The `FastWafGatewayCertificateExpiring` alert fires when a listener certificate expires within
`gateway.alerts.certExpiringDays` (14 days by default). An expired certificate keeps being served; clients that check
expiry refuse it.

Example with cert-manager:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: mqtt
  namespace: iot
spec:
  secretName: mqtt-cert
  dnsNames: [mqtt.example.com]
  issuerRef:
    kind: ClusterIssuer
    name: example-issuer
```

## Keys

Keys stay in memory. The controller reads the Secret through the API and sends the certificate to the proxies of the
Gateway that references it, and to no other proxy. The proxies keep keys apart from their object cache, never write
them to disk (read-only root file system, no writable volume), and never log or export them. The snapshot object that
carries a key has a random salt per leadership epoch, so its digest is not a fingerprint of the key.

## Controller-to-proxy mTLS

The controller pushes snapshots to the proxies on port 9444 over mutual TLS. By default the chart generates one CA and
two leaf certificates (`fastwaf-gateway-controller.<namespace>.svc` and `fastwaf-gateway-proxy.<namespace>.svc`) and
reuses them on upgrades while they are valid, renewing within `gateway.tls.helm.renewBeforeDays`. To use your own,
create the two Secrets (`tls.crt`, `tls.key`, `ca.crt`) and set `gateway.tls.existingSecrets.controller` and
`gateway.tls.existingSecrets.proxy`. `helm template` cannot look up existing Secrets, so with tools that render
without a cluster use `existingSecrets`.
