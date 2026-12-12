# Test certificates

Test-only certificates for the `SnapshotSink` mTLS tests. They protect nothing: the CA keys
were discarded after signing, and every name is an in-cluster example name.

| File | Signed by | SAN (`dNSName`) | EKU |
|---|---|---|---|
| `ca.crt` | self | CN `FastWAF test CA` | CA |
| `ca2.crt` | self | CN `FastWAF test CA 2` | CA |
| `server.crt` / `.key` | `ca` | `fastwaf-dataplane.fastwaf-system.svc` | serverAuth |
| `server-ca2.crt` / `.key` | `ca2` | `fastwaf-dataplane.fastwaf-system.svc` | serverAuth |
| `controller.crt` / `.key` | `ca` | `fastwaf-controller.fastwaf-system.svc` | clientAuth |
| `intruder.crt` / `.key` | `ca` | `fastwaf-intruder.fastwaf-system.svc` | clientAuth |
| `wildcard.crt` / `.key` | `ca` | `*.fastwaf-system.svc` | clientAuth |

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
ca ca "FastWAF test CA"
ca ca2 "FastWAF test CA 2"
leaf server ca fastwaf-dataplane.fastwaf-system.svc serverAuth
leaf server-ca2 ca2 fastwaf-dataplane.fastwaf-system.svc serverAuth
leaf controller ca fastwaf-controller.fastwaf-system.svc clientAuth
leaf intruder ca fastwaf-intruder.fastwaf-system.svc clientAuth
leaf wildcard ca "*.fastwaf-system.svc" clientAuth
rm -f ca.key ca2.key ca.srl ca2.srl
```

Regenerating replaces every file; the tests only depend on the names and signers above.
