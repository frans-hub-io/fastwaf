//! Fuzzes the streaming JSON tokenizer and validator: no panics, and the outcome (error kind,
//! validity, violations, free text) does not depend on how the input is split into chunks.

#![no_main]

use std::sync::OnceLock;

use fastwaf_engine::json::{JsonLimits, JsonTokenizer};
use fastwaf_engine::schema::{CompiledSchemas, PatternLimits, ValidatorConfig, ValidatorState};
use fastwaf_ir::{Additional, ArrayC, ObjectC, Schema, SchemaId, SchemaNode, StringC, TypeSet};
use libfuzzer_sys::fuzz_target;

fn schemas() -> &'static CompiledSchemas {
    static S: OnceLock<CompiledSchemas> = OnceLock::new();
    S.get_or_init(|| {
        let node = |s: Schema| SchemaNode::Schema(Box::new(s));
        let arena = vec![
            node(Schema {
                types: TypeSet::OBJECT,
                object: Some(ObjectC {
                    properties: [("a".to_owned(), SchemaId(1)), ("b".to_owned(), SchemaId(2))]
                        .into(),
                    additional: Additional::Schema(SchemaId(0)),
                    ..ObjectC::default()
                }),
                any_of: vec![SchemaId(3), SchemaId(4)],
                ..Schema::default()
            }),
            node(Schema {
                types: TypeSet::STRING,
                string: Some(StringC {
                    max_len: Some(8),
                    ..StringC::default()
                }),
                ..Schema::default()
            }),
            node(Schema {
                types: TypeSet::ARRAY,
                array: Some(ArrayC {
                    items: Some(SchemaId(0)),
                    unique_items: true,
                    ..ArrayC::default()
                }),
                ..Schema::default()
            }),
            node(Schema {
                types: TypeSet::OBJECT,
                ..Schema::default()
            }),
            SchemaNode::True,
        ];
        CompiledSchemas::compile(
            &arena,
            &[],
            PatternLimits {
                size_limit: 1 << 20,
                dfa_size_limit: 2 << 20,
            },
            "fuzz",
            &mut Vec::new(),
        )
    })
}

type Outcome = (
    Option<String>,
    Option<bool>,
    Vec<(String, &'static str)>,
    Vec<(String, String)>,
);

fn run(data: &[u8], chunk: usize, root: Option<u32>) -> Outcome {
    let s = schemas();
    let limits = JsonLimits {
        max_depth: 16,
        max_total_bytes: 1 << 20,
        ..JsonLimits::default()
    };
    let mut t = JsonTokenizer::new(limits);
    let mut v = ValidatorState::new(
        root,
        ValidatorConfig {
            max_instances: 256,
            ..ValidatorConfig::default()
        },
    );
    let mut err = None;
    for c in data.chunks(chunk.max(1)) {
        if let Err(e) = t.feed(c, &mut v.sink(s)) {
            err = Some(e.kind.code().to_owned());
            break;
        }
    }
    if err.is_none() {
        if let Err(e) = t.finish(&mut v.sink(s)) {
            err = Some(e.kind.code().to_owned());
        }
    }
    (
        err,
        v.result(),
        v.violations()
            .iter()
            .map(|x| (x.pointer.clone(), x.keyword))
            .collect(),
        v.free_text()
            .iter()
            .map(|f| (f.pointer(), f.value().to_owned()))
            .collect(),
    )
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else {
        return;
    };
    let chunk = usize::from(sel % 17) + 1;
    let root = if sel & 0x80 != 0 { Some(0) } else { None };
    let whole = run(body, body.len().max(1), root);
    let split = run(body, chunk, root);
    assert_eq!(whole, split);
});
