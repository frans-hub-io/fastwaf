//! The messages of an upgraded connection.

use fastwaf_core::{MessageDirection, MessageKind};
use fastwaf_ir::ResponseBodyMode;

use super::response_tests::{request, waf};
use super::*;
use crate::exchange::MessageDecision;

async fn text(s: &mut MessageStream, data: &'static str) -> MessageDecision {
    s.message(
        MessageDirection::ToBackend,
        MessageKind::Text,
        Bytes::from_static(data.as_bytes()),
    )
    .await
}

const fn close(code: u16) -> MessageDecision {
    MessageDecision::Close { code }
}

#[tokio::test]
async fn messages_are_judged_after_the_request_ended() {
    let waf = waf(ResponseBodyMode::Buffered);
    let (tx, _) = request(&waf, &[]).await;
    let mut s = tx.messages().await.expect("waf").expect("inspected");
    tx.finish(StreamEnd::Completed);
    assert_eq!(s.max_message_bytes(), 64);
    assert_eq!(text(&mut s, "hello").await, MessageDecision::Forward);
    let attack = "1' UNION SELECT password FROM users--";
    assert_eq!(text(&mut s, attack).await, close(1008));
    assert_eq!(text(&mut s, "hello").await, close(1011), "closed for good");
    let metrics = waf.encode_metrics();
    assert!(
        !metrics
            .lines()
            .any(|l| l.starts_with("fastwaf_requests_total") && l.contains("signature_score")),
        "a message is not a request: {metrics}"
    );
}

#[tokio::test]
async fn refusals_sizes_and_failures_have_their_codes() {
    let waf = waf(ResponseBodyMode::Buffered);
    for (data, code) in [
        ("forbidden", 1008),
        (
            "a message that is much longer than the sixty-four bytes it may have",
            1009,
        ),
        ("panic", 1011),
    ] {
        let (tx, _) = request(&waf, &[]).await;
        let mut s = tx.messages().await.expect("waf").expect("inspected");
        assert_eq!(text(&mut s, data).await, close(code), "{data}");
    }
    let (tx, _) = request(&waf, &[]).await;
    let mut s = tx.messages().await.expect("waf").expect("inspected");
    assert_eq!(s.too_large().await, close(1009));
}
