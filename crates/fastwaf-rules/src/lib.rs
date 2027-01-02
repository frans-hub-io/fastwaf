//! FastWAF signature rule engine (contract §4.4, ADR-11, ADR-13, ADR-14, FW-R40–R44, FW-R11).
//!
//! - [`load_rule_set_yaml`]: the native rule format (`rules.fastwaf.franshub.io/v1`,
//!   `kind: RuleSet`) into a [`fastwaf_ir::RuleSet`], with document limits ([`LoadLimits`]) and
//!   per-rule rejection diagnostics.
//! - [`transform`]: the 0.1 transforms as pure functions with bounded output.
//! - [`CompiledRuleSet::compile`]: linear matchers only on the hot path (`regex-automata`
//!   meta regexes and `RegexSet`s with size limits, Aho-Corasick prefilters and phrase sets),
//!   `fancy-regex` with a backtrack limit only for `engine: backtrack` rules, compile limits
//!   ([`CompileLimits`]) and compiled-size accounting.
//! - [`detectors`]: the built-in `sqli` and `xss` detectors over `fastwaf-libinjection`.
//! - [`CompiledRuleSet::evaluate`]: the entry point the engine calls at pipeline steps 5 and 7
//!   with borrowed [`RequestFields`], a [`RuleSelection`], a per-request [`ScanState`] and
//!   [`ScanBudget`]; it appends [`fastwaf_core::Finding`]s.
//!
//! Hot-path guarantees: matching is linear in the scanned bytes except for `engine: backtrack`
//! rules (bounded by their backtrack limit), memory per request is bounded (transform output
//! ≤ 2 × field, findings ≤ rules), every scan is charged to the budget, and no input panics.
//!
//! - [`load_virtual_patch_pack_yaml`]: CVE rule packs (`kind: VirtualPatchPack`), loaded into
//!   the virtual-patch stage (pipeline step 2) by the controller, never into signatures.
//! - [`crs`]: the embedded OWASP CRS v4.31.0 rule set ([`CRS_V4_31_0`]) written by the
//!   `fastwaf-crs` transpiler, with its `testoverride.yaml` and `NOTICE`.
//! - [`catalog`]: the rule catalog (`rules/catalog.json`) the console's event detail shows, one
//!   card per rule id of the embedded rule sets and the shipped CVE packs.
//!
//! Dependency direction (§2.1): `core` ← `ir` ← `rules` ← `engine`. This crate does no I/O
//! (it reads clocks: wall time and the thread CPU clock in [`clock`]).

mod backtrack;
pub mod bounded;
pub mod catalog;
pub mod clock;
pub mod compile;
pub mod crs;
pub mod detectors;
pub mod eval;
pub mod limits;
pub mod loader;
pub mod pack;
pub mod prefilter;
#[cfg(feature = "profile")]
pub mod profile;
pub mod scope;
pub mod target;
pub mod transform;

pub use compile::{CompileOutput, CompiledRuleSet, RuleInfo};
pub use detectors::{SqliDetector, XssDetector, builtin_detectors};
pub use eval::{
    BudgetLimit, EvalError, FieldExclusions, FieldHit, MAX_FIELD_PATH_BYTES, Pair, RequestFields,
    RuleFilter, RuleSelection, ScanBudget, ScanState, Suppressed, split_base,
};
pub use limits::{CompileLimits, LoadLimits};
pub use loader::{
    API_VERSION, KIND, LoadedRuleSet, MAX_ALL_OF_ITEMS, OPERATORS, from_value, load_rule_set_yaml,
};
pub use pack::{
    LoadedPack, PACK_KIND, PackRule, PackVersion, ReviewDate, VirtualPatchPack,
    load_virtual_patch_pack_yaml, pack_from_value,
};
pub use scope::{CompiledScope, METHOD_OVERRIDE_HEADERS};
pub use target::{Target, TargetKind};
pub use transform::{Transform, TransformBuffers, apply_chain, normalize_chain};

pub use crs::{
    CRS_V4_31_0, CRS_V4_31_0_NOTICE, CRS_V4_31_0_TESTOVERRIDE, CRS_V4_31_0_VERSION,
    crs_v4_31_0_compile_limits, load_crs_v4_31_0,
};

/// The hand-written illustrative base rule file `rules/builtin/fastwaf-base.yaml` (one rule per
/// operator kind; the CRS set comes from the transpiler).
pub const BASE_RULES_YAML: &str = include_str!("../../../rules/builtin/fastwaf-base.yaml");

/// The CVE rule packs shipped with FastWAF (`rules/cve/*.yaml`) as `(pack id, native YAML)`,
/// ordered by id.
pub const CVE_PACKS: &[(&str, &str)] = &[
    (
        "atlassian",
        include_str!("../../../rules/cve/atlassian.yaml"),
    ),
    ("drupal", include_str!("../../../rules/cve/drupal.yaml")),
    (
        "geoserver",
        include_str!("../../../rules/cve/geoserver.yaml"),
    ),
    ("gitlab", include_str!("../../../rules/cve/gitlab.yaml")),
    ("liferay", include_str!("../../../rules/cve/liferay.yaml")),
    ("litellm", include_str!("../../../rules/cve/litellm.yaml")),
    ("magento", include_str!("../../../rules/cve/magento.yaml")),
    ("nextjs", include_str!("../../../rules/cve/nextjs.yaml")),
    ("spring", include_str!("../../../rules/cve/spring.yaml")),
    ("strapi", include_str!("../../../rules/cve/strapi.yaml")),
    ("struts", include_str!("../../../rules/cve/struts.yaml")),
    ("vite", include_str!("../../../rules/cve/vite.yaml")),
    (
        "wordpress",
        include_str!("../../../rules/cve/wordpress.yaml"),
    ),
];

/// Times an expression when the `profile` feature is on; otherwise the bare expression.
#[cfg(not(feature = "profile"))]
macro_rules! timed {
    ($kind:expr, $index:expr, $label:expr, $body:expr) => {
        $body
    };
}
#[cfg(feature = "profile")]
pub(crate) use profile::timed;
#[cfg(not(feature = "profile"))]
pub(crate) use timed;

#[cfg(test)]
mod tests {
    #[test]
    fn every_pack_file_is_embedded() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/cve");
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| {
                let name = e.unwrap().file_name().into_string().unwrap();
                name.strip_suffix(".yaml").map(str::to_owned)
            })
            .collect();
        files.sort();
        let embedded: Vec<&str> = super::CVE_PACKS.iter().map(|(n, _)| *n).collect();
        assert_eq!(embedded, files);
    }

    #[test]
    fn shared_types_are_thread_safe() {
        fn send_sync<T: Send + Sync>() {}
        fn send<T: Send>() {}
        send_sync::<crate::CompiledRuleSet>();
        send_sync::<crate::RuleSelection>();
        send::<crate::ScanState>();
        send::<crate::ScanBudget>();
    }
}
