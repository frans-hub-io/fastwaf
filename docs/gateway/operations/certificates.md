# Certificates

## Listener certificates

A `TLS` listener in `Terminate` mode needs `certificateRefs` to `kubernetes.io/tls` Secrets:

- **Same namespace only.** The Secret must be in the Gateway's namespace. A reference to another namespace gets
  `ResolvedRefs=False` with reason `RefNotPermitted`, even when a `ReferenceGrant` would allow it.
- **Listed namespaces only.** The controller reads Secrets only in `gateway.namespaces`; a Gateway elsewhere gets
  `InvalidCertificateRef`. Add the namespace to the chart values to allow it.
- **Read by name.** The controller reads only the Secrets a Gateway references, by name (`get`); it does not list or
  watch Secrets. It keeps at most 32 MiB of certificate data; a certificate over that budget gets
  `InvalidCertificateRef`.
- **Checked before use.** The Secret must be at most 64 KiB, parse as PEM, and its key must match the first
  certificate. Otherwise the listener gets `InvalidCertificateRef` and the Gateway a Warning event; the message names
  the problem, never key material.
- Several `certificateRefs` are chosen per handshake by matching the client's SNI against each certificate's DNS
  names.

`Passthrough` listeners need no certificate: the proxy reads the SNI from the client hello and forwards the encrypted
stream to the backend that the matching `TLSRoute` names.

## Rotation

Update the Secret (cert-manager does this for you). The controller reads each referenced Secret again every 30
seconds (every 5 seconds while it is missing) and pushes a new snapshot when it changed:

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
carries a key has a random salt per leadership epoch, so its digest is not a fingerprint of the key. The controller
and the proxies overwrite the key copies they hold with zeros when they drop them, as far as the TLS, JSON and gRPC
libraries in between allow; copies inside those libraries are freed without it.

## Controller-to-proxy mTLS

The controller pushes snapshots to the proxies on port 9444 over mutual TLS:

- **Controller.** By default the chart generates a CA (Secret `fastwaf-gateway-mtls-ca`) and the controller's client
  certificate `fastwaf-gateway-controller.<namespace>.svc` (Secret `fastwaf-gateway-controller-tls`), and reuses them
  on upgrades while they are valid, renewing within `gateway.tls.helm.renewBeforeDays`.
- **Proxies.** The controller issues each Gateway's proxies their own server certificate, signed by that CA, for the
  name `<gateway uid>.gateway.fastwaf-gateway-proxy.<namespace>.svc`. It keeps it in the Secret `fwgw-<hash>-tls` in
  the release namespace, owned by the Gateway's proxy Deployment, valid for
  `gateway.tls.proxyCertificates.validityDays` (365) and renewed `renewBeforeDays` (30) before it expires, or when
  the CA changes. It pushes a Gateway's snapshot only to a proxy that presents that Gateway's certificate.

To use your own CA, create a `kubernetes.io/tls` Secret with the CA certificate and key (`tls.crt`, `tls.key`) and a
Secret with the controller's client certificate (`tls.crt`, `tls.key`, `ca.crt`, signed by that CA, DNS name
`fastwaf-gateway-controller.<namespace>.svc`), and set `gateway.tls.existingSecrets.ca` and
`gateway.tls.existingSecrets.controller`. Use a CA dedicated to the gateway. `helm template` cannot look up existing
Secrets, so with tools that render without a cluster use `existingSecrets`.
