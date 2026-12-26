//! gRPC and gRPC-Web bodies through the engine: no panics, and an attack found in a body that
//! arrives whole is also found when the body arrives in pieces.

#![no_main]

use std::sync::{Arc, LazyLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::{BodyChunk, Phases, PluginRegistry, Reason, Step};
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::BodyMode;
use fastwaf_ir::plugins::{GrpcIr, ids};
use fastwaf_testkit::{begin, object, policy};
use libfuzzer_sys::fuzz_target;
use prost_reflect::prost::Message as _;
use prost_reflect::prost_types::field_descriptor_proto::{Label, Type};
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MethodDescriptorProto, ServiceDescriptorProto,
};

const HEADS: [&[(&str, &str)]; 5] = [
    &[("content-type", "application/grpc")],
    &[
        ("content-type", "application/grpc"),
        ("grpc-encoding", "gzip"),
    ],
    &[
        ("content-type", "application/grpc"),
        ("grpc-encoding", "deflate"),
    ],
    &[("content-type", "application/grpc-web+proto")],
    &[("content-type", "application/grpc-web-text")],
];

fn descriptors() -> String {
    let field = |name: &str, number, ty: Type, label: Label| FieldDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        r#type: Some(ty.into()),
        label: Some(label.into()),
        type_name: (ty == Type::Message).then(|| ".demo.Node".to_owned()),
        ..FieldDescriptorProto::default()
    };
    let set = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("demo.proto".into()),
            package: Some("demo".into()),
            syntax: Some("proto3".into()),
            message_type: vec![DescriptorProto {
                name: Some("Node".into()),
                field: vec![
                    field("name", 1, Type::String, Label::Optional),
                    field("child", 2, Type::Message, Label::Optional),
                    field("ids", 3, Type::Int32, Label::Repeated),
                    field("raw", 4, Type::Bytes, Label::Repeated),
                    field("wide", 5, Type::Fixed64, Label::Repeated),
                ],
                ..DescriptorProto::default()
            }],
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

static POLICY: LazyLock<Arc<CompiledPolicy>> = LazyLock::new(|| {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::grpc::register(&mut r);
    let ir = GrpcIr::new(descriptors());
    policy(&r, vec![object(ids::GRPC, &ir)], |p| {
        p.body.mode = BodyMode::Streamed;
    })
});

/// The reason of the verdict; `None` when the body went through without one.
fn run(head: &[(&str, &str)], body: &[u8], piece: usize) -> Option<Reason> {
    let (mut tx, mut step) = begin(&POLICY, "POST", "/demo.Tree/Put", head, false);
    let mut pieces = body.chunks(piece).peekable();
    while let Some(data) = pieces.next() {
        if let Step::Done(v) = step {
            return Some(v.reason);
        }
        let end = pieces.peek().is_none();
        step = tx.on_request_body(BodyChunk {
            data,
            end_of_stream: end,
            last_delivery: end,
        });
    }
    match step {
        Step::Done(v) => Some(v.reason),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let [selector, piece, body @ ..] = data else {
        return;
    };
    if body.is_empty() {
        return;
    }
    let head = HEADS[usize::from(*selector) % HEADS.len()];
    let whole = run(head, body, body.len());
    let split = run(head, body, usize::from(*piece) + 1);
    if whole == Some(Reason::SignatureScore) {
        assert_eq!(split, whole, "found only in one piece");
    }
});
