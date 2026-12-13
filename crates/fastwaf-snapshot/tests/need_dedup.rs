//! A `Need` that names an object several times gets that object once.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use fastwaf_snapshot::PodEndpoint;
use fastwaf_snapshot::proto::controller_message::Msg as C;
use fastwaf_snapshot::proto::data_plane_message::Msg as D;
use fastwaf_snapshot::proto::snapshot_sink_server::{SnapshotSink, SnapshotSinkServer, SyncStream};
use fastwaf_snapshot::proto::{ControllerMessage, DataPlaneMessage, HelloAck, Need};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::codegen::BoxFuture;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

struct RepeatingPod {
    copies: usize,
    last_chunks: Arc<AtomicU64>,
}

impl SnapshotSink for RepeatingPod {
    fn sync(
        &self,
        request: Request<Streaming<ControllerMessage>>,
    ) -> BoxFuture<Response<SyncStream>, Status> {
        let copies = self.copies;
        let counter = Arc::clone(&self.last_chunks);
        Box::pin(async move {
            let mut inbound = request.into_inner();
            let (tx, rx) = mpsc::channel::<Result<DataPlaneMessage, Status>>(16);
            tokio::spawn(async move {
                while let Ok(Some(m)) = inbound.message().await {
                    let reply = match m.msg {
                        Some(C::Hello(_)) => D::HelloAck(HelloAck {
                            pod_name: "repeating".into(),
                            formats: vec![1],
                            ..Default::default()
                        }),
                        Some(C::Offer(o)) => {
                            let m: fastwaf_snapshot::Manifest =
                                serde_json::from_slice(&o.manifest_json).unwrap();
                            let first = m.objects[0].digest.to_string();
                            D::Need(Need {
                                digests: vec![first; copies],
                            })
                        }
                        Some(C::Chunk(c)) => {
                            if c.last {
                                counter.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                        _ => continue,
                    };
                    let _ = tx.send(Ok(DataPlaneMessage::new(reply))).await;
                }
            });
            Ok(Response::new(
                Box::pin(ReceiverStream::new(rx)) as SyncStream
            ))
        })
    }
}

async fn start_repeating(copies: usize) -> (SocketAddr, Arc<AtomicU64>) {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let f = files("server", "ca.crt");
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            std::fs::read(&f.cert).unwrap(),
            std::fs::read(&f.key).unwrap(),
        ))
        .client_ca_root(Certificate::from_pem(std::fs::read(&f.ca).unwrap()));
    let last_chunks = Arc::new(AtomicU64::new(0));
    let svc = RepeatingPod {
        copies,
        last_chunks: Arc::clone(&last_chunks),
    };
    tokio::spawn(async move {
        Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(SnapshotSinkServer::new(svc).max_decoding_message_size(4 << 20))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    (addr, last_chunks)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_digests_in_need_are_sent_once() {
    let (addr, last_chunks) = start_repeating(500).await;
    let p = pusher(1);
    p.set_pods([PodEndpoint {
        name: "repeating".into(),
        addr,
    }]);
    let snap = snapshot(1, 1, 0);
    p.publish(snap.manifest.clone(), &snap.objects)
        .await
        .unwrap();
    eventually("one object sent", || {
        last_chunks.load(Ordering::Relaxed) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(last_chunks.load(Ordering::Relaxed), 1);
    assert_eq!(p.pods()[0].objects_sent, 1);
    assert_eq!(p.pods()[0].last_need.len(), 1);
}
