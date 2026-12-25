# Fail closed

The proxy forwards only bytes it has delimited and accepted. When it cannot decide, it refuses.

## Framing

On an MQTT route the proxy decodes every packet in both directions with its own decoder before it forwards it.
Upstream (and downstream) receive exactly the bytes of complete, accepted packets, plus packets the proxy wrote
itself. Nothing after a refused packet is forwarded.

These close the connection; with MQTT 5 the client first gets a DISCONNECT with the matching reason code
(0x81 Malformed Packet, 0x82 Protocol Error, 0x94 Topic Alias invalid, 0x95 Packet too large, 0x97 Quota exceeded):

- an unknown packet type, reserved flag bits that do not match the packet type, or a packet not allowed in its
  direction or state;
- a non-minimal or 5-byte remaining length, or a length above the current cap (checked before buffering);
- an unknown or repeated single-instance MQTT 5 property;
- invalid UTF-8, or U+0000, in a string; wildcards in a PUBLISH topic;
- a protocol level other than 4 (3.1.1) or 5. MQTT 3.1 (level 3) is refused.

On an MQTT route the proxy dials the broker only after the client's first packet is a CONNECT that the proxy has
accepted (framing and [policy](reference/brokerpolicy.md)). A CONNECT it refuses gets its CONNACK refusal and never
reaches the broker. A client that sends nothing never causes a broker connection: it is closed at the 5-second
CONNECT deadline and counted as `timeout`. Raw routes (TCP without MQTT inspection) dial the backend at accept.

Before the broker accepts the connection, the client may send one CONNECT as its first packet and, with MQTT 5, a few
AUTH packets, each at most 16 KiB, and the CONNECT must arrive within 5 seconds of the transport (after the TLS
handshake on a Terminate listener). Packets a client pipelines after its CONNECT are held, not judged, until the
broker's CONNACK, up to 64 KiB and 32 packets; a refused CONNACK drops them.

## Policy decisions

| Message | Denied by the policy |
|---|---|
| CONNECT (client id, username, Will) | CONNACK 0x87 Not authorized (MQTT 3.1.1: return code 5), then close |
| PUBLISH from the client, QoS 0 | dropped; the connection stays open |
| PUBLISH from the client, QoS 1 or 2 | MQTT 5: PUBACK or PUBREC 0x87, the connection stays open. MQTT 3.1.1 has no negative acknowledgement: the connection is closed |
| SUBSCRIBE | denied filters get the failure code in the SUBACK; allowed filters are forwarded |
| Delivery from the broker | not forwarded; the proxy acknowledges it to the broker |
| A client identity no longer allowed | closed at its next message (MQTT 5: DISCONNECT 0x87) |
| A client without a verified certificate identity, on a policy with [`identity`](reference/brokerpolicy.md#specmqttidentity) | CONNECT: CONNACK 0x87 Not authorized (MQTT 3.1.1: return code 5), then close; later messages close the session |

A route with a `FastWafBrokerPolicy` whose `mqtt` section is missing denies every topic operation (`default: DENY`).
A policy the controller cannot compile is replaced by one that denies every topic operation, and the policy reports
`Accepted=False` with reason `Invalid`: fix the policy to restore traffic. Most mistakes are refused earlier by the API
server (see [FastWafBrokerPolicy validation](reference/brokerpolicy.md#validation)).

A route whose backend port has `appProtocol: mqtt` and no policy is parsed with a policy that allows everything:
framing and size limits apply, topic rules do not. The route reports `fastwaf.franshub.io/PolicyAttached=False` with
reason `AppProtocol`.

## Missing pieces

| Situation | Result |
|---|---|
| A proxy pod has no snapshot yet (start, or controller down) | it binds no listener and stays not Ready, so it gets no traffic |
| The API server does not serve a kind the controller needs, or the controller cannot find out | the controller is not Ready and changes nothing; the proxies keep their snapshot, and proxy pods that start meanwhile get none, see [Kinds the controller needs](operations/controller-loss.md#kinds-the-controller-needs) |
| A snapshot fails validation on the proxy | the last good snapshot keeps serving |
| A listener's certificate or client CA is missing or not usable | the listener is unbound, the others keep serving; the Gateway keeps its Service and address |
| An HTTP, HTTPS or TLS listener is not served, and another listener on its port covers its hostname (for example `*.example.com` and `app.example.com`) | connections for that hostname are closed; they do not go to the other listener |
| A certificate or client CA cannot be read | the version read before stays in use, see [Certificates](operations/certificates.md#when-a-certificate-or-client-ca-is-missing-or-cannot-be-read) |
| The WAF policies of a Gateway's HTTP routes are missing or older than the routes | nothing new is published for the Gateway; the proxies keep their snapshot, see [HTTP routes](http.md#every-route-has-a-waf-policy) |
| A rule of an HTTP route uses something the gateway does not serve | the rule answers 500; it is not served without that part |
| A `BackendTLSPolicy` cannot be used | its backends answer 500, and connections of a `TCPRoute` or `TLSRoute` are closed; they are not reached in cleartext |
| A [`FastWafRoutePolicy`](reference/routepolicy.md) cannot be applied | its rules answer 500; they are never served without the authentication it asks for |
| A `FastWafProxyConfig` is missing or not valid | the data planes behind it do not change |
| A backend Service is missing or not permitted | its share of the weight is refused at accept (`backend_invalid`), on HTTP routes with a 500; the route reports `ResolvedRefs=False` |
| No backend can be dialled within the retry budget | the client is closed; an MQTT client that sent CONNECT gets CONNACK 0x88 Server unavailable (MQTT 3.1.1: return code 3) |
| The broker closes or resets the connection before its CONNACK, also while the proxy writes the CONNECT | the same CONNACK refusal; counted as `upstream` |
| No SNI, or an SNI that matches no listener or route on a TLS port | the connection is closed before any byte is forwarded |
| The memory budget is spent | a new connection is closed right after accept (`admission`); an open one pauses reading until bytes are free, or closes after 30 seconds |
| A destination does not read | the direction stops reading; after 30 seconds without write progress the connection is closed (`stalled`) |

When the proxy closes an MQTT session after the broker has its CONNECT because of a policy or protocol decision (a
revoked identity, a refused MQTT 3.1.1 QoS 1 or 2 PUBLISH, a protocol error), it first sends the broker a DISCONNECT so
that the broker discards the Will; see
[Closes the proxy decides and the Will](policy-freshness.md#closes-the-proxy-decides-and-the-will).

The proxy never falls back to forwarding without inspection. On a listener that can be inspected, the only way to
forward the traffic of an MQTT route without parsing is an explicit, expiring
[`Passthrough` override](reference/listeneroverride.md). A TLS `Passthrough` listener carries encrypted traffic that no
policy can inspect; a route attached to both TLS modes keeps its policy on the `Terminate` listeners.
