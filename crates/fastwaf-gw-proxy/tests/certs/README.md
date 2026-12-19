# Test certificates

Test-only certificates for the gateway proxy tests. They protect nothing: the CA keys were
discarded after signing, and every name is under `example.com`.

| File | Signed by | SAN (`dNSName`) | EKU |
|---|---|---|---|
| `ca.crt` | self | CN `FastWAF gateway test CA` | CA |
| `client-ca.crt` | self | CN `FastWAF gateway test client CA` | CA |
| `client-ca2.crt` | self | CN `FastWAF gateway test client CA 2` | CA |
| `a.crt` / `.key` | `ca` | `a.example.com` | serverAuth |
| `a2.crt` / `.key` | `ca` | `a.example.com` (a second key, for rotation) | serverAuth |
| `b.crt` / `.key` | `ca` | `b.example.com` | serverAuth |
| `wild.crt` / `.key` | `ca` | `*.example.com` | serverAuth |
| `sink.crt` / `.key` | `ca` | `gw-proxy.example.com` (snapshot sink) | serverAuth |
| `controller.crt` / `.key` | `ca` | `controller.example.com` | clientAuth |
| `client.crt` / `.key` | `client-ca` | `device1.example.com` | clientAuth |
| `client2.crt` / `.key` | `client-ca2` | `device2.example.com` | clientAuth |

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
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=DNS:%s\n" "$4" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -CAcreateserial -out "$1.crt" -days $DAYS -extfile "$1.ext" 2>/dev/null
  rm "$1.csr" "$1.ext"
}
ca ca "FastWAF gateway test CA"
ca client-ca "FastWAF gateway test client CA"
ca client-ca2 "FastWAF gateway test client CA 2"
leaf a ca a.example.com serverAuth
leaf a2 ca a.example.com serverAuth
leaf b ca b.example.com serverAuth
leaf wild ca "*.example.com" serverAuth
leaf sink ca gw-proxy.example.com serverAuth
leaf controller ca controller.example.com clientAuth
leaf client client-ca device1.example.com clientAuth
leaf client2 client-ca2 device2.example.com clientAuth
rm -f ca.key client-ca.key client-ca2.key ca.srl client-ca.srl client-ca2.srl
```
