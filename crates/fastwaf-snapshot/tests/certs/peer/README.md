# Peer authorization test certificates

Test-only certificates for the per-RPC authorization tests of the internal listener
(`tests/peer_auth.rs`). They protect nothing: the CA keys were discarded after signing, and every
name is an in-cluster example name.

The controller CA and both console CAs have the **same subject name** on purpose: the tests check
that identities are told apart by the CA key, not by the issuer name.

| File | Signed by | SAN (`dNSName`) | EKU |
|---|---|---|---|
| `controller-ca.crt` | self | CN `FastWAF peer test CA` | CA |
| `console-ca.crt` | self | CN `FastWAF peer test CA` (another key) | CA |
| `console-ca-next.crt` | self | CN `FastWAF peer test CA` (a third key) | CA |
| `other-ca.crt` | self | CN `FastWAF peer other CA` | CA |
| `controller-ca-same-key.crt` | self, with the `controller-ca` key | CN `FastWAF peer twin CA` | CA |
| `server.crt` / `.key` | `controller-ca` | `fastwaf-dataplane.fastwaf-system.svc` | serverAuth |
| `controller.crt` / `.key` | `controller-ca` | `fastwaf-controller.fastwaf-system.svc` | clientAuth |
| `console.crt` / `.key` | `console-ca` | `fastwaf-console-collector.fastwaf-console.svc` | clientAuth |
| `console-next.crt` / `.key` | `console-ca-next` | `fastwaf-console-collector.fastwaf-console.svc` | clientAuth |
| `console-as-controller.crt` / `.key` | `console-ca` | `fastwaf-controller.fastwaf-system.svc` | clientAuth |
| `controller-as-console.crt` / `.key` | `controller-ca` | `fastwaf-console-collector.fastwaf-console.svc` | clientAuth |
| `other.crt` / `.key` | `other-ca` | `fastwaf-controller.fastwaf-system.svc` | clientAuth |
| `nested-controller-ca.crt` | self | CN `FastWAF peer nested root CA` | CA |
| `nested-console-ca.crt` | `nested-controller-ca` | CN `FastWAF peer nested sub CA` | CA |
| `nested-controller.crt` | `nested-controller-ca` | `fastwaf-controller.fastwaf-system.svc` | clientAuth |
| `nested-console-as-controller-chain.crt` | `nested-console-ca` (leaf, then `nested-console-ca.crt`) | `fastwaf-controller.fastwaf-system.svc` | clientAuth |

Keys are ECDSA P-256 (PKCS#8); validity is 100 years. Generated with OpenSSL 3.0:

```sh
set -eu
DAYS=36500
ca() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.crt" -days $DAYS \
    -subj "/CN=$2" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
}
leaf() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key.tmp" -out "$1.csr" -subj "/CN=$3"
  openssl pkcs8 -topk8 -nocrypt -in "$1.key.tmp" -out "$1.key"
  rm "$1.key.tmp"
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=DNS:%s\n" "$4" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -CAcreateserial -out "$1.crt" -days $DAYS -extfile "$1.ext"
  rm "$1.csr" "$1.ext"
}
ca controller-ca "FastWAF peer test CA"
ca console-ca "FastWAF peer test CA"
ca console-ca-next "FastWAF peer test CA"
ca other-ca "FastWAF peer other CA"
openssl req -x509 -key controller-ca.key -out controller-ca-same-key.crt -days $DAYS -subj "/CN=FastWAF peer twin CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
leaf server controller-ca fastwaf-dataplane.fastwaf-system.svc serverAuth
leaf controller controller-ca fastwaf-controller.fastwaf-system.svc clientAuth
leaf console console-ca fastwaf-console-collector.fastwaf-console.svc clientAuth
leaf console-next console-ca-next fastwaf-console-collector.fastwaf-console.svc clientAuth
leaf console-as-controller console-ca fastwaf-controller.fastwaf-system.svc clientAuth
leaf controller-as-console controller-ca fastwaf-console-collector.fastwaf-console.svc clientAuth
leaf other other-ca fastwaf-controller.fastwaf-system.svc clientAuth
rm -f ./*-ca.key ./*-ca-next.key ./*.srl
```

The `nested-*` files (keys discarded, the leaves need none) come from a CA whose sub-CA serves as the console CA:

```sh
set -eu
DAYS=36500
ca nested-controller-ca "FastWAF peer nested root CA"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout nested-console-ca.key -out nested-console-ca.csr \
  -subj "/CN=FastWAF peer nested sub CA"
printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > ca.ext
openssl x509 -req -in nested-console-ca.csr -CA nested-controller-ca.crt -CAkey nested-controller-ca.key -CAcreateserial \
  -out nested-console-ca.crt -days $DAYS -extfile ca.ext
leaf nested-controller nested-controller-ca fastwaf-controller.fastwaf-system.svc clientAuth
leaf nested-console-as-controller nested-console-ca fastwaf-controller.fastwaf-system.svc clientAuth
cat nested-console-as-controller.crt nested-console-ca.crt > nested-console-as-controller-chain.crt
rm -f nested-*.key nested-*.csr nested-console-as-controller.crt ca.ext ./*.srl
```
