//! gRPC messages through the engine.

use std::io::Write;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::{Action, BodyChunk, Phases, PluginRegistry, Reason, Step};
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::BodyMode;
use fastwaf_ir::plugins::{CheckAction, GrpcIr, ids};
use fastwaf_testkit::{begin, object, policy, request, rules, try_policy};
use prost_reflect::prost::Message as _;
use prost_reflect::prost_types::field_descriptor_proto::{Label, Type};
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MethodDescriptorProto, ServiceDescriptorProto,
};

fn descriptors() -> String {
    let field =
        |name: &str, number, ty: Type, label: Label, of: Option<&str>| FieldDescriptorProto {
            name: Some(name.into()),
            number: Some(number),
            r#type: Some(ty.into()),
            label: Some(label.into()),
            type_name: of.map(str::to_owned),
            ..FieldDescriptorProto::default()
        };
    let node = DescriptorProto {
        name: Some("Node".into()),
        field: vec![
            field("name", 1, Type::String, Label::Optional, None),
            field(
                "child",
                2,
                Type::Message,
                Label::Optional,
                Some(".demo.Node"),
            ),
            field("ids", 3, Type::Int32, Label::Repeated, None),
        ],
        ..DescriptorProto::default()
    };
    let set = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("demo.proto".into()),
            package: Some("demo".into()),
            syntax: Some("proto3".into()),
            message_type: vec![node],
            service: vec![ServiceDescriptorProto {
                name: Some("Tree".into()),
                method: vec![MethodDescriptorProto {
                    name: Some("Put".into()),
                    input_type: Some(".demo.Node".into()),
                    output_type: Some(".demo.Node".into()),
                    client_streaming: Some(true),
                    ..MethodDescriptorProto::default()
                }],
                ..ServiceDescriptorProto::default()
            }],
            ..FileDescriptorProto::default()
        }],
    };
    STANDARD.encode(set.encode_to_vec())
}

fn len(number: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![number << 3 | 2];
    let mut n = data.len();
    while n > 0x7f {
        out.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(data);
    out
}

fn frame(flag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![flag];
    out.extend_from_slice(&u32::try_from(data.len()).expect("length").to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn waf(mode: BodyMode, tune: impl FnOnce(&mut GrpcIr)) -> Arc<CompiledPolicy> {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::grpc::register(&mut r);
    let mut ir = GrpcIr::new(descriptors());
    tune(&mut ir);
    policy(&r, vec![object(ids::GRPC, &ir)], |p| p.body.mode = mode)
}

const GRPC: &[(&str, &str)] = &[("content-type", "application/grpc")];
const ATTACK: &[u8] = b"1' UNION SELECT password FROM users--";

fn put(
    p: &Arc<CompiledPolicy>,
    head: &[(&str, &str)],
    body: &[u8],
) -> (Reason, Option<&'static str>) {
    let (tx, v) = request(p, "POST", "/demo.Tree/Put", head, Some(body));
    (v.reason, tx.detail())
}

#[test]
fn nested_strings_are_scanned() {
    let p = waf(BodyMode::BufferedPartial, |_| {});
    let node = |name: &[u8]| frame(0, &len(2, &len(2, &len(1, name))));
    assert_eq!(put(&p, GRPC, &node(b"oak")).0, Reason::Allowed);
    assert_eq!(put(&p, GRPC, &node(ATTACK)).0, Reason::SignatureScore);
    let two = [node(b"oak"), node(ATTACK)].concat();
    assert_eq!(put(&p, GRPC, &two).0, Reason::SignatureScore);
}

#[test]
fn every_carrier_is_read() {
    let p = waf(BodyMode::BufferedPartial, |_| {});
    let message = len(1, ATTACK);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&message).expect("gzip");
    let gz = frame(1, &gz.finish().expect("gzip"));
    let zipped = &[
        ("content-type", "application/grpc"),
        ("grpc-encoding", "gzip"),
    ];
    assert_eq!(put(&p, zipped, &gz).0, Reason::SignatureScore);
    assert_eq!(
        put(&p, GRPC, &gz),
        (Reason::ContentPolicy, Some("grpc.encoding"))
    );
    let text = STANDARD.encode(frame(0, &message));
    let web = &[("content-type", "application/grpc-web-text+proto")];
    assert_eq!(put(&p, web, text.as_bytes()).0, Reason::SignatureScore);
    let connect = &[("content-type", "application/proto")];
    assert_eq!(put(&p, connect, &message).0, Reason::SignatureScore);
}

#[test]
fn limits() {
    let p = waf(BodyMode::BufferedPartial, |ir| {
        ir.max_depth = 5;
        ir.max_message_bytes = 1000;
        ir.max_messages = 3;
        ir.max_fields = 100;
    });
    let mut deep = Vec::new();
    for _ in 0..5 {
        deep = len(2, &deep);
    }
    assert_eq!(put(&p, GRPC, &frame(0, &deep)).1, Some("grpc.depth"));
    assert_eq!(
        put(&p, GRPC, &frame(0, &[0; 1001])).1,
        Some("grpc.messageSize")
    );
    assert_eq!(put(&p, GRPC, &frame(0, &[]).repeat(3)).0, Reason::Allowed);
    assert_eq!(
        put(&p, GRPC, &frame(0, &[]).repeat(4)).1,
        Some("grpc.messages")
    );
    assert_eq!(
        put(&p, GRPC, &frame(0, &len(3, &[1; 200]))).1,
        Some("grpc.fields")
    );
    let mut bomb = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    bomb.write_all(&vec![0; 100_000]).expect("gzip");
    let bomb = frame(1, &bomb.finish().expect("gzip"));
    let zipped = &[
        ("content-type", "application/grpc"),
        ("grpc-encoding", "gzip"),
    ];
    assert_eq!(put(&p, zipped, &bomb).1, Some("grpc.messageSize"));
}

#[test]
fn broken_framing_and_messages_are_refused() {
    let p = waf(BodyMode::BufferedPartial, |_| {});
    for body in [
        &frame(0, b"\x0a\x05ab")[..],
        &frame(2, b"")[..],
        &frame(0, b"")[..3],
        &frame(0, b"\x0b")[..],
        &frame(0, b"\x0c")[..],
        &frame(0, &[0xff; 11])[..],
    ] {
        assert_eq!(put(&p, GRPC, body).0, Reason::ParseError, "{body:?}");
    }
}

#[test]
fn what_the_descriptors_do_not_know() {
    let p = waf(BodyMode::BufferedPartial, |_| {});
    let body = frame(0, &len(9, ATTACK));
    assert_eq!(put(&p, GRPC, &body).0, Reason::SignatureScore);
    let (tx, v) = request(
        &p,
        "POST",
        "/demo.Tree/Cut",
        GRPC,
        Some(&frame(0, b"\x0a\x01a")),
    );
    assert_eq!(v.action, Action::Log);
    assert_eq!(rules(&tx), ["grpc.unknownMethod"]);
    let strict = waf(BodyMode::BufferedPartial, |ir| {
        ir.unknown_method = CheckAction::Block;
        ir.unknown_field = CheckAction::Block;
    });
    assert_eq!(put(&strict, GRPC, &body).1, Some("grpc.unknownField"));
    let (tx, _) = request(&strict, "POST", "/demo.Tree/Cut", GRPC, Some(b""));
    assert_eq!(tx.detail(), Some("grpc.unknownMethod"));
}

#[test]
fn a_stream_is_judged_message_by_message_without_a_total_limit() {
    let p = waf(BodyMode::Streamed, |_| {});
    let (mut tx, step) = begin(&p, "POST", "/demo.Tree/Put", GRPC, false);
    assert!(matches!(step, Step::NeedBody));
    let mut feed = |data: &[u8]| {
        tx.on_request_body(BodyChunk {
            data,
            end_of_stream: false,
            last_delivery: false,
        })
    };
    let good = frame(0, &len(1, &[b'a'; 60_000]));
    for _ in 0..40 {
        assert!(matches!(feed(&good), Step::NeedBody | Step::Continue));
    }
    let bad = frame(0, &len(1, ATTACK));
    assert!(matches!(feed(&bad[..20]), Step::NeedBody | Step::Continue));
    let Step::Done(v) = feed(&bad[20..]) else {
        panic!("not refused");
    };
    assert_eq!(v.reason, Reason::SignatureScore);
}

#[test]
fn a_descriptor_set_must_be_valid() {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::grpc::register(&mut r);
    for set in ["%", "AAAA", ""] {
        let ir = GrpcIr::new(set.into());
        assert!(try_policy(&r, vec![object(ids::GRPC, &ir)], |_| {}).is_err());
    }
}
