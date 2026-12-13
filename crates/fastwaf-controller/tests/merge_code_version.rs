//! Guards `fastwaf_controller::merge::MERGE_CODE_VERSION`: a fixed corpus of Gateways, routes
//! and policies (`tests/data/merge-code/corpus.yaml`) goes through the offline reconcile with an
//! empty built-in rule set (so rule content never changes the result), and a digest of the
//! effective policies, the binding table and the policies' failures is compared with
//! `tests/data/merge-code/golden.json`.
//!
//! When merge, chain building or lowering changes what comes out, the test fails until
//! `MERGE_CODE_VERSION` is incremented and the golden file is regenerated with
//! `FASTWAF_UPDATE_MERGE_CODE=1 cargo test -p fastwaf-controller --test merge_code_version`.
//! Regeneration refuses a changed output under an unchanged version unless the corpus itself
//! changed (the golden file records the corpus digest too).

use std::path::PathBuf;

use fastwaf_controller::build::BuiltinRules;
use fastwaf_controller::merge::MERGE_CODE_VERSION;
use fastwaf_controller::offline::{self, OfflineInput};
use fastwaf_core::Digest;
use fastwaf_ir::RuleSet;
use serde_json::{Value, json};

const UPDATE_ENV: &str = "FASTWAF_UPDATE_MERGE_CODE";

fn data(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/merge-code")
        .join(file)
}

fn corpus() -> String {
    std::fs::read_to_string(data("corpus.yaml")).unwrap()
}

async fn effective_output() -> Value {
    let text = corpus();
    let mut input = OfflineInput::new(offline::read_documents(&text).unwrap());
    input.builtin = Some(
        BuiltinRules::from_rule_set(RuleSet {
            name: "merge-code-probe".into(),
            version: "0".into(),
            rules: Vec::new(),
        })
        .unwrap(),
    );
    let r = offline::run(input).await.unwrap();
    let effective: Vec<Value> = r
        .plan
        .effective
        .iter()
        .map(|(chain, e)| {
            let bytes = r
                .objects
                .get(&e.digest)
                .unwrap_or_else(|| panic!("POLICY object {} missing", e.digest));
            json!({
                "chain": chain
                    .iter()
                    .map(|(level, key)| json!([level, key.to_string()]))
                    .collect::<Vec<_>>(),
                "policy": serde_json::from_slice::<Value>(bytes).unwrap(),
            })
        })
        .collect();
    let failures: Vec<Value> = r
        .failures()
        .into_iter()
        .map(|(k, f)| json!({"policy": k.to_string(), "failures": f}))
        .collect();
    json!({
        "effective": effective,
        "bindings": serde_json::to_value(&r.plan.bindings).unwrap(),
        "mergeErrors": serde_json::to_value(&r.plan.merge_errors).unwrap(),
        "failures": failures,
    })
}

fn digest_of(v: &Value) -> String {
    let bytes = fastwaf_ir::canonical::to_canonical_vec(v).unwrap();
    format!("sha256:{}", Digest::sha256(&bytes).to_hex())
}

#[tokio::test]
async fn merge_code_version_matches_the_golden_output() {
    let output = effective_output().await;
    assert!(
        output["effective"].as_array().is_some_and(|a| a.len() >= 3),
        "the corpus produces several effective policies: {output:#}"
    );
    assert!(
        output["failures"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["policy"] == "shop/broken")),
        "the corpus keeps an invalid policy: {output:#}"
    );
    let digest = digest_of(&output);
    let path = data("golden.json");
    let golden: Value = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let golden_version = golden["mergeCodeVersion"].as_str().unwrap_or_default();
    let golden_digest = golden["digest"].as_str().unwrap_or_default();
    let corpus_digest = format!("sha256:{}", Digest::sha256(corpus().as_bytes()).to_hex());
    let corpus_changed = golden["corpusDigest"].as_str() != Some(corpus_digest.as_str());
    let output_changed = golden_digest != digest;
    let version_changed = golden_version != MERGE_CODE_VERSION;
    if std::env::var_os(UPDATE_ENV).is_some() {
        assert!(
            !(output_changed && !version_changed && !corpus_changed),
            "the effective policies changed (golden {golden_digest}, now {digest}) but \
             MERGE_CODE_VERSION is still {MERGE_CODE_VERSION}: increment it in \
             crates/fastwaf-controller/src/merge.rs first"
        );
        let body = json!({
            "mergeCodeVersion": MERGE_CODE_VERSION,
            "digest": digest,
            "corpusDigest": corpus_digest,
            "output": output,
        });
        std::fs::write(&path, serde_json::to_string_pretty(&body).unwrap() + "\n").unwrap();
        return;
    }
    assert!(
        !output_changed || version_changed,
        "the effective policies of tests/data/merge-code/corpus.yaml changed (golden \
         {golden_digest}, now {digest}): increment MERGE_CODE_VERSION in \
         crates/fastwaf-controller/src/merge.rs (now {MERGE_CODE_VERSION}) and regenerate \
         with {UPDATE_ENV}=1 cargo test -p fastwaf-controller --test merge_code_version"
    );
    assert!(
        !version_changed && !output_changed,
        "MERGE_CODE_VERSION is {MERGE_CODE_VERSION} but tests/data/merge-code/golden.json \
         records {golden_version:?}: regenerate with {UPDATE_ENV}=1 cargo test -p \
         fastwaf-controller --test merge_code_version"
    );
    assert_eq!(
        golden["output"], output,
        "golden.json output and digest disagree"
    );
    assert!(
        !corpus_changed,
        "tests/data/merge-code/corpus.yaml changed: regenerate with {UPDATE_ENV}=1 cargo test -p \
         fastwaf-controller --test merge_code_version"
    );
}

#[test]
fn merge_code_version_is_a_decimal_counter() {
    assert!(
        !MERGE_CODE_VERSION.is_empty()
            && MERGE_CODE_VERSION.bytes().all(|b| b.is_ascii_digit())
            && !MERGE_CODE_VERSION.starts_with('0'),
        "{MERGE_CODE_VERSION}"
    );
}
