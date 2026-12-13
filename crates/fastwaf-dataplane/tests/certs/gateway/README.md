# Gateway TLS test certificates

Test-only certificates for the gateway TLS tests (9002/8081). They protect nothing: the CA keys were
discarded after signing, and every name is an in-cluster example name.

| File | Signed by | SAN | EKU |
|---|---|---|---|
| `ca.crt` | self | CN `FastWAF gateway test CA` | CA |
| `ca2.crt` | self | CN `FastWAF gateway test CA 2` | CA |
| `ca-bundle.crt` | — | `ca.crt` followed by `ca2.crt` | — |
| `server.crt` / `.key`, `server2.crt` / `.key` | `ca` | DNS `fastwaf-dataplane.fastwaf-system.svc`, `fastwaf-dataplane.fastwaf-system.svc.cluster.local`, `localhost`; IP `127.0.0.1` | serverAuth |
| `client.crt` / `.key` | `ca` | DNS `fastwaf-gateway-client` | clientAuth |
| `client-other.crt` / `.key` | `ca` | DNS `other-client` | clientAuth |
| `client-ca2.crt` / `.key` | `ca2` | DNS `fastwaf-gateway-client` | clientAuth |
| `rogue-client.crt` / `.key` | a discarded self-signed CA | DNS `fastwaf-gateway-client` | clientAuth |

Keys are ECDSA P-256 (PKCS#8); validity is 100 years. Generated with OpenSSL 3.0:

```sh
set -eu
DAYS=36500
ca() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.crt" -days $DAYS \
    -subj "/CN=$2" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
leaf() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key.tmp" -out "$1.csr" -subj "/CN=$3" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$1.key.tmp" -out "$1.key"
  rm "$1.key.tmp"
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n" "$4" "$5" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -CAcreateserial -out "$1.crt" -days $DAYS -extfile "$1.ext" 2>/dev/null
  rm "$1.csr" "$1.ext"
}
SRV="DNS:fastwaf-dataplane.fastwaf-system.svc,DNS:fastwaf-dataplane.fastwaf-system.svc.cluster.local,DNS:localhost,IP:127.0.0.1"
ca ca "FastWAF gateway test CA"
ca ca2 "FastWAF gateway test CA 2"
ca rogue-ca "Rogue test CA"
leaf server ca fastwaf-dataplane.fastwaf-system.svc serverAuth "$SRV"
leaf server2 ca fastwaf-dataplane.fastwaf-system.svc serverAuth "$SRV"
leaf client ca fastwaf-gateway-client clientAuth "DNS:fastwaf-gateway-client"
leaf client-other ca other-client clientAuth "DNS:other-client"
leaf client-ca2 ca2 fastwaf-gateway-client clientAuth "DNS:fastwaf-gateway-client"
leaf rogue-client rogue-ca fastwaf-gateway-client clientAuth "DNS:fastwaf-gateway-client"
cat ca.crt ca2.crt > ca-bundle.crt
rm -f ca.key ca2.key rogue-ca.key rogue-ca.crt *.srl
```
