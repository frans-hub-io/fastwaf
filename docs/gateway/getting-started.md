# Getting started on kind

This page puts an MQTT broker behind a FastWAF Gateway on a local [kind](https://kind.sigs.k8s.io/) cluster, with a
plain TCP listener on 1883 and a TLS listener on 8883, and limits what clients may publish with a
`FastWafBrokerPolicy`. It takes about ten minutes.

You need `kind`, `kubectl`, `helm` 3 and `openssl`.

## 1. Cluster and Gateway API CRDs

```sh
kind create cluster --name fastwaf-gw
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.1/standard-install.yaml
```

The standard channel of Gateway API v1.6 and later serves `TCPRoute`, `TLSRoute` and `UDPRoute` at `v1`.

## 2. FastWAF with the gateway

Set `VERSION` to a FastWAF release that includes the gateway (see [Release notes](../release-notes.md)). kind has no
LoadBalancer implementation, so the proxies use a ClusterIP Service, and one proxy replica is enough here:

```sh
VERSION=<release>
helm install fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version "$VERSION" \
  --namespace fastwaf-system --create-namespace \
  --set gateway.enabled=true --set 'gateway.namespaces={iot}' \
  --set gateway.proxy.serviceType=ClusterIP --set gateway.proxy.replicas=1 \
  --set-json 'networkPolicy.gatewaySelectors=[{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"no-http-gateway"}}}]'
kubectl -n fastwaf-system rollout status deployment/fastwaf-gateway-controller
kubectl get gatewayclass fastwaf
```

The chart also installs the HTTP WAF, which needs `networkPolicy.gatewaySelectors`; with no HTTP gateway in this
cluster, a selector that matches nothing is fine. `gateway.namespaces` lists the namespaces whose Gateways may use
certificate Secrets. Gateways of the class are accepted only in namespaces labelled
`fastwaf.franshub.io/gateway-class=fastwaf` (see [Security model](security-model.md)); the next step labels `iot`.

## 3. A broker

```sh
kubectl create namespace iot
kubectl label namespace iot fastwaf.franshub.io/gateway-class=fastwaf
kubectl -n iot apply -f - <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata:
  name: mosquitto
data:
  mosquitto.conf: |
    listener 1883
    allow_anonymous true
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: broker
spec:
  selector:
    matchLabels:
      app: broker
  template:
    metadata:
      labels:
        app: broker
    spec:
      containers:
        - name: mosquitto
          image: eclipse-mosquitto:2
          ports:
            - containerPort: 1883
          volumeMounts:
            - name: config
              mountPath: /mosquitto/config
      volumes:
        - name: config
          configMap:
            name: mosquitto
---
apiVersion: v1
kind: Service
metadata:
  name: broker
spec:
  selector:
    app: broker
  ports:
    - name: mqtt
      port: 1883
      appProtocol: mqtt
YAML
```

`appProtocol: mqtt` makes the gateway parse MQTT on routes to this port even without a policy.

## 4. A certificate for the TLS listener

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj /CN=mqtt.example.com -addext subjectAltName=DNS:mqtt.example.com \
  -keyout mqtt.key -out mqtt.crt
kubectl -n iot create secret tls mqtt-cert --cert=mqtt.crt --key=mqtt.key
```

Certificates are read only from the Gateway's own namespace, and only in namespaces listed in `gateway.namespaces`.

## 5. Gateway and routes

```sh
kubectl -n iot apply -f - <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge
spec:
  gatewayClassName: fastwaf
  listeners:
    - name: mqtt
      protocol: TCP
      port: 1883
    - name: mqtts
      protocol: TLS
      port: 8883
      hostname: mqtt.example.com
      tls:
        mode: Terminate
        certificateRefs:
          - name: mqtt-cert
---
apiVersion: gateway.networking.k8s.io/v1
kind: TCPRoute
metadata:
  name: broker
spec:
  parentRefs:
    - name: edge
      sectionName: mqtt
  rules:
    - backendRefs:
        - name: broker
          port: 1883
---
apiVersion: gateway.networking.k8s.io/v1
kind: TLSRoute
metadata:
  name: broker-tls
spec:
  parentRefs:
    - name: edge
      sectionName: mqtts
  hostnames:
    - mqtt.example.com
  rules:
    - backendRefs:
        - name: broker
          port: 1883
YAML
kubectl -n iot wait gateway/edge --for=condition=Programmed --timeout=120s
GW=$(kubectl -n iot get gateway edge -o jsonpath='{.status.addresses[0].value}')
echo "$GW"
```

The controller creates `fwgw-<hash>` Deployment, Service and NetworkPolicy objects in `fastwaf-system`
(`kubectl -n fastwaf-system get deploy,svc,networkpolicy -l app.kubernetes.io/managed-by=fastwaf-gateway`).
`Programmed=True` means a proxy pod has applied the Gateway's snapshot.

## 6. A broker policy

Allow each device to publish and subscribe only under its own client id, deny everything else:

```sh
kubectl -n iot apply -f - <<'YAML'
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafBrokerPolicy
metadata:
  name: telemetry
spec:
  targetRefs:
    - kind: TCPRoute
      name: broker
    - kind: TLSRoute
      name: broker-tls
  mqtt:
    default: DENY
    clients:
      allowIds: ["dev*"]
    maxQos: 1
    rules:
      - name: own-topics
        action: ALLOW
        operations: [PUBLISH, SUBSCRIBE, DELIVER]
        topics: ["sensors/%c/#"]
    rateLimits:
      - name: per-device
        key: CLIENT_ID
        requests: 10
        periodMs: 1000
YAML
kubectl -n iot get fastwafbrokerpolicy telemetry
```

`ACCEPTED` turns `True` once the policy inspects a route. `%c` stands for the client id.

## 7. Try it

Run a client pod with the Mosquitto tools. The TLS listener selects routes by SNI, so the pod resolves
`mqtt.example.com` to the Gateway address:

```sh
kubectl -n iot run client --image=eclipse-mosquitto:2 --restart=Never \
  --overrides="{\"spec\":{\"hostAliases\":[{\"ip\":\"$GW\",\"hostnames\":[\"mqtt.example.com\"]}]}}" \
  --command -- sleep 3600
kubectl -n iot wait pod/client --for=condition=Ready
kubectl -n iot cp mqtt.crt client:/tmp/ca.crt
```

Allowed: a device publishes under its own id, over TCP and over TLS.

```sh
kubectl -n iot exec client -- mosquitto_pub -V mqttv5 -h "$GW" -p 1883 -i dev1 -q 1 -t sensors/dev1/temp -m 21
kubectl -n iot exec client -- mosquitto_pub -V mqttv5 -h mqtt.example.com -p 8883 --cafile /tmp/ca.crt \
  -i dev1 -q 1 -t sensors/dev1/temp -m 21
```

Denied: another device's topic. MQTT 5 gets PUBACK 0x87, so `mosquitto_pub` reports that the publish was not
authorized; the connection itself was accepted.

```sh
kubectl -n iot exec client -- mosquitto_pub -V mqttv5 -h "$GW" -p 1883 -i dev1 -q 1 -t sensors/dev2/temp -m 21
```

Denied: a client id outside `allowIds` gets CONNACK 0x87 and is never connected to the broker.

```sh
kubectl -n iot exec client -- mosquitto_pub -V mqttv5 -h "$GW" -p 1883 -i intruder -q 1 -t sensors/intruder/temp -m 1
```

The proxy writes an audit event for each denial to its log:

```sh
kubectl -n fastwaf-system logs -l app.kubernetes.io/name=fastwaf-gateway-proxy --tail=20 | grep mqtt_decision
```

## Clean up

```sh
kind delete cluster --name fastwaf-gw
```

## Next

- Limit connections per listener: [FastWafListenerPolicy](reference/listenerpolicy.md).
- Bypass inspection for a migration window: [FastWafListenerOverride](reference/listeneroverride.md).
- Scrape the metrics and install the alerts: [Metrics and alerts](reference/metrics.md).
