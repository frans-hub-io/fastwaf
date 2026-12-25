# Certificates

## Listener certificates

A `TLS` listener in `Terminate` mode needs `certificateRefs` to `kubernetes.io/tls` Secrets:

- **Same namespace only.** The Secret must be in the Gateway's namespace. A reference to another namespace gets
  `ResolvedRefs=False` with reason `RefNotPermitted`, even when a `ReferenceGrant` would allow it.
- **Listed namespaces only.** The controller reads Secrets only in `gateway.namespaces`; a Gateway elsewhere gets
  `InvalidCertificateRef`. Add the namespace to the chart values to allow it.
- **Read by name.** The controller reads only the Secrets a Gateway references, by name (`get`); it does not list or
  watch Secrets. Secrets of a Gateway that is not accepted are not read.
- **Budgets.** The listeners of one Gateway can reference 128 distinct Secrets and client CA ConfigMaps; listeners
  beyond that get `InvalidCertificateRef`. Each namespace also has its own budget for the data the controller keeps:
  32 MiB of certificates and 8 MiB of client CAs divided by the number of `gateway.namespaces`, but between 256 KiB
  and 2 MiB of certificates and between 64 KiB and 512 KiB of client CAs. Older Gateways come first. A new certificate
  over the budget gets `InvalidCertificateRef`; a renewed one leaves the version already in use in place, with a
  Warning event `ReferenceOutdated`. Other namespaces never affect the budget.
- **Checked before use.** The Secret must be at most 64 KiB, parse as PEM, and its key must match the first
  certificate. Otherwise the listener gets `InvalidCertificateRef` and the Gateway a Warning event; the message names
  the problem, never key material.
- Several `certificateRefs` are chosen per handshake by matching the client's SNI against each certificate's DNS
  names.

`Passthrough` listeners need no certificate: the proxy reads the SNI from the client hello and forwards the encrypted
stream to the backend that the matching `TLSRoute` names.

## Client certificates

`spec.tls.frontend` of the Gateway makes its `TLS` listeners in `Terminate` mode require a client certificate:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: mqtt
  namespace: iot
spec:
  gatewayClassName: fastwaf
  tls:
    frontend:
      default:
        validation:
          caCertificateRefs:
            - group: ""
              kind: ConfigMap
              name: devices-ca
  listeners:
    - name: mqtts
      port: 8883
      protocol: TLS
      hostname: mqtt.example.com
      tls:
        certificateRefs:
          - name: mqtt-cert
```

- **CA bundle.** Each `caCertificateRefs` entry is a ConfigMap in the Gateway's namespace with PEM certificates under
  `ca.crt`, at most 64 KiB. The namespace must be listed in `gateway.namespaces`. Several references are trusted
  together. The proxies receive only the certificates, no other content of the ConfigMap.
- **Per port.** An entry in `perPort` replaces the default for the listeners on its port. An entry without
  `validation` turns the check off on that port.
- **Which listeners.** Gateway API describes the field for HTTPS listeners; FastWAF applies it to `TLS` listeners in
  `Terminate` mode. `Passthrough` listeners do not end TLS, so the backend must check its clients. `TCP` and `UDP`
  listeners have no TLS.
- **Fails closed.** When any reference cannot be used, the listeners it applies to are not programmed: they report
  `ResolvedRefs=False` with `InvalidCACertificateRef`, `InvalidCACertificateKind` or `RefNotPermitted`, and also
  `Accepted=False` with `NoValidCACertificate` when no reference is usable.
- **Mode.** Only `AllowValidOnly` (the default) is supported. `AllowInsecureFallback` gets `Accepted=False` with
  `UnsupportedValue`.
- **Rotation.** The controller reads the ConfigMap again every 30 seconds. To replace a CA, first add the new
  certificate next to the old one, reissue the client certificates, then remove the old one. After a change, TLS
  session tickets stop working, and an open connection whose client certificate no longer verifies is closed: parsed
  MQTT connections at their next message, others when the change is applied.
- **Expiry.** Access ends when the client certificate expires. An expired certificate is refused, also when the client
  resumes an earlier TLS session. An open connection closes within a few seconds of the expiry (within about a minute
  if the clock of the node was changed) with the reason `client_cert_expired`; an MQTT 5 client gets DISCONNECT 0x87.
  Clients should renew the certificate and reconnect before it expires. This is about the client's own certificate: when
  an intermediate certificate expires, new and resumed sessions are refused, but open connections stay.

To tie MQTT client ids or usernames to the certificate, see
[spec.mqtt.identity](../reference/brokerpolicy.md#specmqttidentity).

## Rotation

Update the Secret (cert-manager does this for you). The controller reads each referenced Secret again every 30
seconds (every 5 seconds while it is missing) and pushes a new snapshot when it changed:

- new handshakes use the new certificate;
- open connections keep the certificate they negotiated;
- `fastwaf_gw_cert_not_after_seconds{listener}` shows the new expiry.

## When a certificate or client CA is missing or cannot be read

| Situation | Result |
|---|---|
| The object does not exist or is not usable | its listeners are unbound and their open connections go through the [staged drain](rollout.md#staged-drain); the other listeners keep serving. The Gateway keeps its Deployment, Service and address, also when no listener is left, and the listeners return when the object does |
| The controller cannot read it (for example, the API server refuses the request), and it was read before | the version read before stays in use; after three failed reads in a row a Warning event `ReferenceOutdated` says so |
| The controller cannot read it and never has since it became leader | the listener reports `ResolvedRefs=False` and `Programmed=False` with reason `Pending` and the error of the read. If the controller has already published a snapshot of the Gateway, the listener is served with the certificates and client CAs it names that were read, and is left out until the read succeeds when no certificate, or no client CA where client certificates are required, is among them. A certificate or client CA that the Gateway no longer names is not used. Other listeners, routes and policies are updated as usual |
| The same, and the controller has not published a snapshot of that Gateway since it became leader | nothing changes for that Gateway until the read succeeds, because the controller does not know what the running proxies serve. Its proxies keep their snapshot, and the Gateway reports `Programmed=False` with reason `Pending`. Route, policy and certificate changes, also those that withdraw access, take effect only then. A new Gateway without proxies does not wait: it serves its other listeners, if it has any |

Other Gateways are not affected in any of these cases.

A read gets 1 second. After a read without an answer the next one gets more time, up to 10 seconds, so a slow API server
delays changes but does not stop them.

To replace a certificate or client CA without an interruption, add the new reference next to the old one, wait for
`ResolvedRefs=True`, then remove the old one.

## Expiry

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

The controller pushes snapshots to the proxies on port 9444 over mutual TLS. The controller pod holds two client
certificates: this one for the proxies, and another one for the shared data plane, from another CA. The gateway
certificate keeps the name `fastwaf-gateway-controller.<namespace>.svc`, although the Deployment is
`fastwaf-controller`.

- **Controller.** By default the chart generates a CA (Secret `fastwaf-gateway-mtls-ca`) and the controller's client
  certificate `fastwaf-gateway-controller.<namespace>.svc` (Secret `fastwaf-gateway-controller-tls`), and reuses them
  on upgrades while they are valid, renewing within `gateway.tls.helm.renewBeforeDays`.
- **Proxies.** The controller issues each Gateway's proxies their own server certificate, signed by that CA, for the
  name `<gateway uid>.gateway.fastwaf-gateway-proxy.<namespace>.svc`. It keeps it in the Secret `fwgw-<hash>-tls` in
  the release namespace, owned by the Gateway's proxy Deployment, valid for
  `gateway.tls.proxyCertificates.validityDays` (365) and renewed `renewBeforeDays` (30) before it expires, or when
  the CA changes. It pushes a Gateway's snapshot only to a proxy that presents that Gateway's certificate.

The controller certificate that the chart generates is renewed only by `helm upgrade`: run one in the last
`gateway.tls.helm.renewBeforeDays` (180) days before it expires, since proxies accept snapshots only with a valid
certificate. To see the date:

```sh
kubectl -n fastwaf-system get secret fastwaf-gateway-controller-tls -o jsonpath='{.data.tls\.crt}' \
  | base64 -d | openssl x509 -noout -enddate
```

The controller manages these Secrets in the release namespace; keep the Secrets of other workloads in other namespaces.

To use your own CA, create a `kubernetes.io/tls` Secret with the CA certificate and key (`tls.crt`, `tls.key`) and a
Secret with the controller's client certificate (`tls.crt`, `tls.key`, `ca.crt`, signed by that CA, DNS name
`fastwaf-gateway-controller.<namespace>.svc`), and set `gateway.tls.existingSecrets.ca` and
`gateway.tls.existingSecrets.controller`. Use a CA dedicated to the gateway. `helm template` cannot look up existing
Secrets, so with tools that render without a cluster use `existingSecrets`.
