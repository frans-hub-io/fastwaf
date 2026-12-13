//! `fastwaf.snapshot.v1` wire messages and the `SnapshotSink` gRPC service (contract §5.2).
//!
//! The messages are hand-written `prost` structs that match the proto sketch of §5.2 field by
//! field (names, numbers, types, the two `oneof msg`); a golden-bytes test pins the encoding.
//! The service and client are hand-written equivalents of what `tonic-build` would generate
//! for `service SnapshotSink { rpc Sync(stream ControllerMessage) returns (stream
//! DataPlaneMessage); }`, using the `tonic-prost` codec.

/// Fully qualified service name.
pub const SERVICE_NAME: &str = "fastwaf.snapshot.v1.SnapshotSink";
/// HTTP/2 path of the `Sync` method.
pub const SYNC_PATH: &str = "/fastwaf.snapshot.v1.SnapshotSink/Sync";

/// A message from the controller to a data-plane pod.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ControllerMessage {
    /// The message.
    #[prost(oneof = "controller_message::Msg", tags = "1, 2, 3, 4, 5")]
    pub msg: ::core::option::Option<controller_message::Msg>,
}

/// `oneof msg` of [`ControllerMessage`].
pub mod controller_message {
    /// The message.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Msg {
        /// Opens the stream.
        #[prost(message, tag = "1")]
        Hello(super::Hello),
        /// Offers a manifest.
        #[prost(message, tag = "2")]
        Offer(super::Offer),
        /// A piece of a gzip-compressed object.
        #[prost(message, tag = "3")]
        Chunk(super::ObjectChunk),
        /// Asks the pod for cached objects (recovery, §5.5).
        #[prost(message, tag = "4")]
        Fetch(super::Fetch),
        /// Keepalive.
        #[prost(message, tag = "5")]
        Ping(super::Ping),
    }
}

/// A message from a data-plane pod to the controller.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DataPlaneMessage {
    /// The message.
    #[prost(oneof = "data_plane_message::Msg", tags = "1, 2, 3, 4, 5")]
    pub msg: ::core::option::Option<data_plane_message::Msg>,
}

/// `oneof msg` of [`DataPlaneMessage`].
pub mod data_plane_message {
    /// The message.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Msg {
        /// Answers `Hello`.
        #[prost(message, tag = "1")]
        HelloAck(super::HelloAck),
        /// Digests the pod is missing for the offered manifest.
        #[prost(message, tag = "2")]
        Need(super::Need),
        /// Result of applying an offered manifest.
        #[prost(message, tag = "3")]
        Applied(super::Applied),
        /// A piece of a cached object (answer to `Fetch`).
        #[prost(message, tag = "4")]
        Chunk(super::ObjectChunk),
        /// Keepalive answer.
        #[prost(message, tag = "5")]
        Pong(super::Pong),
    }
}

/// Opens a stream.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Hello {
    /// Leader epoch (Lease `leaseTransitions`).
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    /// Controller version.
    #[prost(string, tag = "2")]
    pub controller_version: ::prost::alloc::string::String,
    /// Manifest/object formats the controller can write.
    #[prost(uint32, repeated, tag = "3")]
    pub formats: ::prost::alloc::vec::Vec<u32>,
}

/// The pod's answer to `Hello`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HelloAck {
    /// Pod name.
    #[prost(string, tag = "1")]
    pub pod_name: ::prost::alloc::string::String,
    /// Pod uid.
    #[prost(string, tag = "2")]
    pub pod_uid: ::prost::alloc::string::String,
    /// Data-plane version.
    #[prost(string, tag = "3")]
    pub version: ::prost::alloc::string::String,
    /// Edition (`community` or `enterprise`).
    #[prost(string, tag = "4")]
    pub edition: ::prost::alloc::string::String,
    /// Registered plugins.
    #[prost(message, repeated, tag = "5")]
    pub plugins: ::prost::alloc::vec::Vec<Plugin>,
    /// Formats the pod reads (N and N−1).
    #[prost(uint32, repeated, tag = "6")]
    pub formats: ::prost::alloc::vec::Vec<u32>,
    /// The applied snapshot, absent before the first apply.
    #[prost(message, optional, tag = "7")]
    pub current: ::core::option::Option<Current>,
    /// Cached object digests (at most 10 000).
    #[prost(string, repeated, tag = "8")]
    pub cached: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
}

/// A registered plugin.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Plugin {
    /// Plugin id.
    #[prost(string, tag = "1")]
    pub id: ::prost::alloc::string::String,
    /// Config format version.
    #[prost(uint32, tag = "2")]
    pub version: u32,
    /// Enterprise feature id, empty for Community.
    #[prost(string, tag = "3")]
    pub feature: ::prost::alloc::string::String,
}

/// Position and digest of the applied snapshot.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Current {
    /// Epoch.
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    /// Sequence.
    #[prost(uint64, tag = "2")]
    pub sequence: u64,
    /// Manifest digest.
    #[prost(string, tag = "3")]
    pub digest: ::prost::alloc::string::String,
}

/// Offers a manifest.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Offer {
    /// Canonical JSON of the manifest.
    #[prost(bytes = "vec", tag = "1")]
    pub manifest_json: ::prost::alloc::vec::Vec<u8>,
}

/// Digests the pod is missing (empty = all present).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Need {
    /// Missing object digests.
    #[prost(string, repeated, tag = "1")]
    pub digests: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
}

/// Asks for cached objects.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Fetch {
    /// Object digests.
    #[prost(string, repeated, tag = "1")]
    pub digests: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
}

/// A piece of the gzip stream of one object.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ObjectChunk {
    /// Object digest (sha256 of the uncompressed bytes).
    #[prost(string, tag = "1")]
    pub digest: ::prost::alloc::string::String,
    /// Offset of `data` in the compressed stream.
    #[prost(uint64, tag = "2")]
    pub offset: u64,
    /// Compressed bytes (at most 1 MiB).
    #[prost(bytes = "vec", tag = "3")]
    pub data: ::prost::alloc::vec::Vec<u8>,
    /// Last chunk of the object.
    #[prost(bool, tag = "4")]
    pub last: bool,
}

/// Result of applying an offered manifest.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Applied {
    /// Manifest epoch.
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    /// Manifest sequence.
    #[prost(uint64, tag = "2")]
    pub sequence: u64,
    /// Manifest digest.
    #[prost(string, tag = "3")]
    pub digest: ::prost::alloc::string::String,
    /// Whether the snapshot is now current.
    #[prost(bool, tag = "4")]
    pub ok: bool,
    /// Errors when `ok` is false.
    #[prost(message, repeated, tag = "5")]
    pub errors: ::prost::alloc::vec::Vec<ApplyError>,
}

/// One apply error.
#[derive(Clone, PartialEq, Eq, Hash, ::prost::Message)]
pub struct ApplyError {
    /// Object digest, or `manifest`.
    #[prost(string, tag = "1")]
    pub object: ::prost::alloc::string::String,
    /// `SnapshotError::code` value (plus `stale`, `protocol`).
    #[prost(string, tag = "2")]
    pub code: ::prost::alloc::string::String,
    /// Message.
    #[prost(string, tag = "3")]
    pub message: ::prost::alloc::string::String,
}

/// Keepalive.
#[derive(Clone, Copy, PartialEq, ::prost::Message)]
pub struct Ping {}

/// Keepalive answer. Carries the pod's client-address observations (contract §5.2, §7.9);
/// empty when nothing was observed or the pod does not report them.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Pong {
    /// One entry per gateway binding with traffic in the pod's observation window.
    #[prost(message, repeated, tag = "1")]
    pub client_ip: ::prost::alloc::vec::Vec<ClientIpObservation>,
}

/// Client-address resolution counts of one binding over the pod's observation window (about
/// the last ten minutes).
#[derive(Clone, PartialEq, Eq, Hash, ::prost::Message)]
pub struct ClientIpObservation {
    /// Gateway kind (`envoy-gateway`, `kgateway`, `istio`, `traefik`, `external-auth`,
    /// `unknown`).
    #[prost(string, tag = "1")]
    pub gateway: ::prost::alloc::string::String,
    /// The binding as the audit event names it (`httproute/shop/orders/rule/0`,
    /// `middleware/shop/fastwaf-orders`); empty for unmapped traffic and for the overflow
    /// entry beyond the pod's binding limit.
    #[prost(string, tag = "2")]
    pub binding: ::prost::alloc::string::String,
    /// Requests seen.
    #[prost(uint64, tag = "3")]
    pub requests: u64,
    /// Requests whose client address is a private peer while the request carries forwarding
    /// headers that no trusted-proxy setting let FastWAF use (every client may share the
    /// address of a load balancer).
    #[prost(uint64, tag = "4")]
    pub shared_peer: u64,
}

impl ControllerMessage {
    /// Wraps a oneof value.
    pub fn new(msg: controller_message::Msg) -> Self {
        ControllerMessage { msg: Some(msg) }
    }
}

impl DataPlaneMessage {
    /// Wraps a oneof value.
    pub fn new(msg: data_plane_message::Msg) -> Self {
        DataPlaneMessage { msg: Some(msg) }
    }
}

/// Client for `fastwaf.snapshot.v1.SnapshotSink` (what `tonic-build` would generate).
pub mod snapshot_sink_client {
    use tonic::codegen::http::Uri;
    use tonic::codegen::{Body, Bytes, GrpcMethod, StdError, http};

    /// `SnapshotSink` client.
    #[derive(Debug, Clone)]
    pub struct SnapshotSinkClient<T> {
        inner: tonic::client::Grpc<T>,
    }

    impl<T> SnapshotSinkClient<T>
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<StdError>,
        T::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        /// A client over a transport (usually a `tonic::transport::Channel`).
        pub fn new(inner: T) -> Self {
            SnapshotSinkClient {
                inner: tonic::client::Grpc::new(inner),
            }
        }

        /// A client with an explicit origin.
        pub fn with_origin(inner: T, origin: Uri) -> Self {
            SnapshotSinkClient {
                inner: tonic::client::Grpc::with_origin(inner, origin),
            }
        }

        /// Limits decoded message size.
        #[must_use]
        pub fn max_decoding_message_size(mut self, limit: usize) -> Self {
            self.inner = self.inner.max_decoding_message_size(limit);
            self
        }

        /// Limits encoded message size.
        #[must_use]
        pub fn max_encoding_message_size(mut self, limit: usize) -> Self {
            self.inner = self.inner.max_encoding_message_size(limit);
            self
        }

        /// `rpc Sync(stream ControllerMessage) returns (stream DataPlaneMessage)`.
        pub async fn sync(
            &mut self,
            request: impl tonic::IntoStreamingRequest<Message = super::ControllerMessage>,
        ) -> Result<tonic::Response<tonic::codec::Streaming<super::DataPlaneMessage>>, tonic::Status>
        {
            self.inner
                .ready()
                .await
                .map_err(|e| tonic::Status::unknown(format!("service not ready: {}", e.into())))?;
            let codec = tonic_prost::ProstCodec::default();
            let path = http::uri::PathAndQuery::from_static(super::SYNC_PATH);
            let mut req = request.into_streaming_request();
            req.extensions_mut()
                .insert(GrpcMethod::new(super::SERVICE_NAME, "Sync"));
            self.inner.streaming(req, path, codec).await
        }
    }
}

/// Server for `fastwaf.snapshot.v1.SnapshotSink` (what `tonic-build` would generate).
pub mod snapshot_sink_server {
    use std::convert::Infallible;

    use tonic::codegen::{Arc, Body, BoxFuture, BoxStream, Context, Poll, Service, StdError, http};

    /// The response stream of `Sync`.
    pub type SyncStream = BoxStream<super::DataPlaneMessage>;

    /// Implemented by the data plane ([`crate::sink::SnapshotSinkService`]).
    pub trait SnapshotSink: Send + Sync + 'static {
        /// Handles one `Sync` stream.
        fn sync(
            &self,
            request: tonic::Request<tonic::Streaming<super::ControllerMessage>>,
        ) -> BoxFuture<tonic::Response<SyncStream>, tonic::Status>;
    }

    /// Tower service routing `/fastwaf.snapshot.v1.SnapshotSink/Sync` to a [`SnapshotSink`].
    #[derive(Debug)]
    pub struct SnapshotSinkServer<T> {
        inner: Arc<T>,
        max_decoding_message_size: Option<usize>,
        max_encoding_message_size: Option<usize>,
    }

    impl<T> SnapshotSinkServer<T> {
        /// Wraps a service.
        pub fn new(inner: T) -> Self {
            Self::from_arc(Arc::new(inner))
        }

        /// Wraps a shared service.
        pub fn from_arc(inner: Arc<T>) -> Self {
            SnapshotSinkServer {
                inner,
                max_decoding_message_size: None,
                max_encoding_message_size: None,
            }
        }

        /// Limits decoded message size.
        #[must_use]
        pub fn max_decoding_message_size(mut self, limit: usize) -> Self {
            self.max_decoding_message_size = Some(limit);
            self
        }

        /// Limits encoded message size.
        #[must_use]
        pub fn max_encoding_message_size(mut self, limit: usize) -> Self {
            self.max_encoding_message_size = Some(limit);
            self
        }
    }

    impl<T> Clone for SnapshotSinkServer<T> {
        fn clone(&self) -> Self {
            SnapshotSinkServer {
                inner: Arc::clone(&self.inner),
                max_decoding_message_size: self.max_decoding_message_size,
                max_encoding_message_size: self.max_encoding_message_size,
            }
        }
    }

    struct SyncSvc<T>(Arc<T>);

    impl<T: SnapshotSink> tonic::server::StreamingService<super::ControllerMessage> for SyncSvc<T> {
        type Response = super::DataPlaneMessage;
        type ResponseStream = SyncStream;
        type Future = BoxFuture<tonic::Response<Self::ResponseStream>, tonic::Status>;

        fn call(
            &mut self,
            request: tonic::Request<tonic::Streaming<super::ControllerMessage>>,
        ) -> Self::Future {
            self.0.sync(request)
        }
    }

    impl<T, B> Service<http::Request<B>> for SnapshotSinkServer<T>
    where
        T: SnapshotSink,
        B: Body + Send + 'static,
        B::Error: Into<StdError> + Send + 'static,
    {
        type Response = http::Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<B>) -> Self::Future {
            if req.uri().path() == super::SYNC_PATH {
                let inner = Arc::clone(&self.inner);
                let max_decoding = self.max_decoding_message_size;
                let max_encoding = self.max_encoding_message_size;
                Box::pin(async move {
                    let codec = tonic_prost::ProstCodec::default();
                    let mut grpc = tonic::server::Grpc::new(codec)
                        .apply_max_message_size_config(max_decoding, max_encoding);
                    Ok(grpc.streaming(SyncSvc(inner), req).await)
                })
            } else {
                Box::pin(async move {
                    let mut response = http::Response::new(tonic::body::Body::default());
                    let headers = response.headers_mut();
                    headers.insert(
                        tonic::Status::GRPC_STATUS,
                        (tonic::Code::Unimplemented as i32).into(),
                    );
                    headers.insert(
                        http::header::CONTENT_TYPE,
                        tonic::metadata::GRPC_CONTENT_TYPE,
                    );
                    Ok(response)
                })
            }
        }
    }

    impl<T> tonic::server::NamedService for SnapshotSinkServer<T> {
        const NAME: &'static str = super::SERVICE_NAME;
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::controller_message::Msg as C;
    use super::data_plane_message::Msg as D;
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn c(msg: C) -> String {
        hex(&ControllerMessage::new(msg).encode_to_vec())
    }

    fn d(msg: D) -> String {
        hex(&DataPlaneMessage::new(msg).encode_to_vec())
    }

    /// Golden bytes written from the proto3 encoding rules for the §5.2 sketch (field numbers,
    /// wire types, packed `repeated uint32`), not captured from the encoder.
    #[test]
    fn golden_bytes() {
        assert_eq!(
            c(C::Hello(Hello {
                epoch: 7,
                controller_version: "0.1.0".into(),
                formats: vec![1, 2],
            })),
            concat!("0a0d", "0807", "1205", "302e312e30", "1a02", "0102")
        );
        assert_eq!(
            c(C::Offer(Offer {
                manifest_json: b"{}".to_vec()
            })),
            concat!("1204", "0a02", "7b7d")
        );
        assert_eq!(
            c(C::Chunk(ObjectChunk {
                digest: "d".into(),
                offset: 300,
                data: vec![0xff],
                last: true,
            })),
            concat!("1a0b", "0a0164", "10ac02", "1a01ff", "2001")
        );
        assert_eq!(
            c(C::Fetch(Fetch {
                digests: vec!["a".into(), "b".into()]
            })),
            concat!("2206", "0a0161", "0a0162")
        );
        assert_eq!(c(C::Ping(Ping {})), "2a00");

        assert_eq!(
            d(D::HelloAck(HelloAck {
                pod_name: "p".into(),
                pod_uid: "u".into(),
                version: "v".into(),
                edition: "e".into(),
                plugins: vec![Plugin {
                    id: "x".into(),
                    version: 1,
                    feature: "f".into(),
                }],
                formats: vec![1],
                current: Some(Current {
                    epoch: 2,
                    sequence: 3,
                    digest: "g".into(),
                }),
                cached: vec!["c".into()],
            })),
            concat!(
                "0a25", "0a0170", "120175", "1a0176", "220165", "2a08", "0a0178", "1001", "1a0166",
                "320101", "3a07", "0802", "1003", "1a0167", "420163"
            )
        );
        assert_eq!(
            d(D::Need(Need {
                digests: vec!["n".into()]
            })),
            concat!("1203", "0a016e")
        );
        assert_eq!(
            d(D::Applied(Applied {
                epoch: 1,
                sequence: 2,
                digest: "m".into(),
                ok: false,
                errors: vec![ApplyError {
                    object: "o".into(),
                    code: "c".into(),
                    message: "x".into(),
                }],
            })),
            concat!(
                "1a12", "0801", "1002", "1a016d", "2a09", "0a016f", "120163", "1a0178"
            )
        );
        assert_eq!(
            d(D::Chunk(ObjectChunk {
                digest: String::new(),
                offset: 0,
                data: vec![],
                last: false,
            })),
            "2200"
        );
        assert_eq!(d(D::Pong(Pong::default())), "2a00");
        assert_eq!(
            d(D::Pong(Pong {
                client_ip: vec![ClientIpObservation {
                    gateway: "traefik".into(),
                    binding: "m".into(),
                    requests: 3,
                    shared_peer: 2,
                }],
            })),
            concat!(
                "2a12",
                "0a10",
                "0a07",
                "7472616566696b",
                "12016d",
                "1803",
                "2002"
            )
        );
        assert_eq!(hex(&DataPlaneMessage { msg: None }.encode_to_vec()), "");
    }

    #[test]
    fn round_trip_and_garbage() {
        let m = ControllerMessage::new(C::Hello(Hello {
            epoch: u64::MAX,
            controller_version: "ü".into(),
            formats: vec![1],
        }));
        let bytes = m.encode_to_vec();
        assert_eq!(ControllerMessage::decode(bytes.as_slice()).unwrap(), m);
        assert!(ControllerMessage::decode(&[0x0a, 0xff][..]).is_err());
        assert!(DataPlaneMessage::decode(&[0xff; 4][..]).is_err());
    }
}
