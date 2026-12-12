//! Load and compile limits (contract §4.4, ADR-11, ADR-14, FW-R44).

use std::collections::BTreeSet;

/// Limits applied while loading a native rule YAML document.
///
/// They are enforced twice: `serde-saphyr`'s own budget stops the parser early (events,
/// aliases, depth, nodes), and the loader re-checks depth and node counts on the parsed tree,
/// so the limits hold even if the parser's accounting changes between versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadLimits {
    /// Document size in bytes.
    pub max_bytes: usize,
    /// Nesting depth of mappings and sequences.
    pub max_depth: usize,
    /// Total YAML nodes (mappings, sequences and scalars).
    pub max_nodes: usize,
    /// YAML aliases (`*ref`) and anchors.
    pub max_aliases: usize,
    /// Parser events replayed through aliases in total (bounds alias expansion work).
    pub max_alias_replay_events: usize,
    /// Rules in one document.
    pub max_rules: usize,
    /// Bytes of any single string value (patterns, phrases, ids).
    pub max_string_bytes: usize,
    /// Items in any single list (targets, transforms, `pm` phrases, `ipMatch` networks).
    pub max_list_len: usize,
}

impl Default for LoadLimits {
    fn default() -> Self {
        LoadLimits {
            max_bytes: 16 * 1024 * 1024,
            max_depth: 16,
            max_nodes: 1_000_000,
            max_aliases: 1_000,
            max_alias_replay_events: 100_000,
            max_rules: 20_000,
            max_string_bytes: 64 * 1024,
            max_list_len: 100_000,
        }
    }
}

/// Compile limits (`CompileLimits`, contract §4.4; defaults are the contract's final values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileLimits {
    /// Per pattern NFA size limit (`regex` `size_limit`), 1 MiB.
    pub regex_size_limit: usize,
    /// Per pattern lazy DFA cache capacity (`regex` `dfa_size_limit`), 2 MiB.
    pub regex_dfa_size_limit: usize,
    /// Whole rule set compiled heap size, 64 MiB.
    pub max_compiled_bytes: usize,
    /// `fancy-regex` backtrack limit for `engine: backtrack` rules, 10 000.
    pub backtrack_limit: usize,
    /// Pattern length in bytes.
    pub max_pattern_bytes: usize,
    /// Regex nesting limit (parser recursion bound).
    pub regex_nest_limit: u32,
    /// Rules in one rule set.
    pub max_rules: usize,
    /// Transforms in one chain (after `none` resets are resolved).
    pub max_chain_len: usize,
    /// Build Aho-Corasick prefilters. `false` evaluates every `rx` rule through its group's
    /// `RegexSet`; results are identical, only the work differs (used by the property test).
    pub prefilter: bool,
    /// Rule ids allowed to use `engine: backtrack` (the transpiler's `testoverride.yaml`).
    /// `None` allows every rule that asks for it; `Some(empty)` forbids backtracking entirely.
    pub backtrack_allow_list: Option<BTreeSet<String>>,
}

impl Default for CompileLimits {
    fn default() -> Self {
        CompileLimits {
            regex_size_limit: 1024 * 1024,
            regex_dfa_size_limit: 2 * 1024 * 1024,
            max_compiled_bytes: 64 * 1024 * 1024,
            backtrack_limit: 10_000,
            max_pattern_bytes: 64 * 1024,
            regex_nest_limit: 128,
            max_rules: 20_000,
            max_chain_len: 16,
            prefilter: true,
            backtrack_allow_list: None,
        }
    }
}
