//! Property tests of the route trie (FW-R52): static segments win over parameters, the first of
//! two operations with the same method and shape wins and the second is a `route.conflict`
//! warning, and every lookup agrees with a brute-force oracle.

use fastwaf_core::{Diagnostic, Digest, diag::codes};
use fastwaf_engine::schema::PatternLimits;
use fastwaf_engine::{CompiledApi, RouteLookup};
use fastwaf_ir::{ApiModel, ApiSpec, FastwafExt, Method, Operation, ServerBinding, SpecVersion};
use proptest::prelude::*;

const STATICS: [&str; 3] = ["a", "b", "c"];
const METHODS: [Method; 2] = [Method::Get, Method::Post];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Seg {
    Static(&'static str),
    Param,
}

fn template(segs: &[Seg]) -> String {
    let mut out = String::new();
    for (i, s) in segs.iter().enumerate() {
        out.push('/');
        match s {
            Seg::Static(v) => out.push_str(v),
            Seg::Param => out.push_str(&format!("{{v{i}}}")),
        }
    }
    out
}

fn seg() -> impl Strategy<Value = Seg> {
    prop_oneof![
        3 => (0..STATICS.len()).prop_map(|i| Seg::Static(STATICS[i])),
        2 => Just(Seg::Param),
    ]
}

fn route() -> impl Strategy<Value = (usize, Vec<Seg>)> {
    (0..METHODS.len(), prop::collection::vec(seg(), 1..4))
}

fn concrete() -> impl Strategy<Value = (usize, Vec<&'static str>)> {
    (
        0..METHODS.len(),
        prop::collection::vec(prop_oneof![Just("a"), Just("b"), Just("zz")], 1..4),
    )
}

fn compile(routes: &[(usize, Vec<Seg>)]) -> (CompiledApi, Vec<Diagnostic>) {
    let operations = routes
        .iter()
        .enumerate()
        .map(|(i, (m, segs))| Operation {
            id: format!("op{i}"),
            method: METHODS[*m],
            template: template(segs),
            params: Vec::new(),
            body: None,
            security: Vec::new(),
            ext: FastwafExt::default(),
        })
        .collect();
    let model = ApiModel {
        specs: vec![ApiSpec {
            name: "trie".into(),
            source_digest: Digest::sha256(b"trie"),
            version: SpecVersion::Oas31,
            servers: vec![ServerBinding {
                hosts: vec![],
                base_path: "/".into(),
                match_hosts: false,
            }],
            operations,
            schemas: vec![],
            patterns: vec![],
            security_schemes: vec![],
        }],
    };
    let mut diags = Vec::new();
    let limits = PatternLimits {
        size_limit: 1 << 20,
        dfa_size_limit: 2 << 20,
    };
    let api = CompiledApi::compile(&model, limits, &mut diags);
    (api, diags)
}

fn matches(shape: &[Seg], path: &[&str]) -> bool {
    shape.len() == path.len()
        && shape.iter().zip(path).all(|(s, p)| match s {
            Seg::Static(v) => v == p,
            Seg::Param => true,
        })
}

/// Static before parameter at the first segment where two shapes differ.
fn more_specific(a: &[Seg], b: &[Seg]) -> bool {
    for (x, y) in a.iter().zip(b) {
        match (x, y) {
            (Seg::Static(_), Seg::Param) => return true,
            (Seg::Param, Seg::Static(_)) => return false,
            _ => {}
        }
    }
    false
}

/// The first route of each (method, shape): the operation that must answer.
fn winners(routes: &[(usize, Vec<Seg>)]) -> Vec<(usize, Vec<Seg>, usize)> {
    let mut out: Vec<(usize, Vec<Seg>, usize)> = Vec::new();
    for (i, (m, segs)) in routes.iter().enumerate() {
        if !out.iter().any(|(om, os, _)| om == m && os == segs) {
            out.push((*m, segs.clone(), i));
        }
    }
    out
}

fn oracle(routes: &[(usize, Vec<Seg>)], method: usize, path: &[&str]) -> Option<usize> {
    let wins = winners(routes);
    let mut best: Option<&Vec<Seg>> = None;
    for (_, shape, _) in &wins {
        if matches(shape, path) && best.is_none_or(|b| more_specific(shape, b)) {
            best = Some(shape);
        }
    }
    let best = best?;
    wins.iter()
        .find(|(m, s, _)| *m == method && s == best)
        .map(|(_, _, i)| *i)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn duplicate_shapes_are_conflicts_and_the_first_wins(
        routes in prop::collection::vec(route(), 1..12),
    ) {
        let (api, diags) = compile(&routes);
        let conflicts = diags.iter().filter(|d| d.code == codes::ROUTE_CONFLICT).count();
        let wins = winners(&routes);
        prop_assert_eq!(conflicts, routes.len() - wins.len(), "{:?}", diags);
        prop_assert_eq!(api.operations.len(), wins.len());
        for (m, segs, first) in &wins {
            let path: Vec<String> = segs
                .iter()
                .map(|s| match s {
                    Seg::Static(v) => (*v).to_owned(),
                    Seg::Param => "zz".to_owned(),
                })
                .collect();
            let refs: Vec<&str> = path.iter().map(String::as_str).collect();
            let canonical = format!("/{}", path.join("/"));
            let expected = oracle(&routes, *m, &refs);
            prop_assert_eq!(expected, Some(*first));
            match api.route(METHODS[*m].as_str().as_bytes(), b"api.example.com", &canonical) {
                RouteLookup::Matched { operation, path_params } => {
                    prop_assert_eq!(&api.operations[operation].id, &format!("op{first}"));
                    let params = segs.iter().filter(|s| **s == Seg::Param).count();
                    prop_assert_eq!(path_params.len(), params);
                    prop_assert!(path_params.iter().all(|(_, v)| v == "zz"));
                }
                RouteLookup::NotFound => prop_assert!(false, "{canonical} not found"),
            }
        }
    }

    #[test]
    fn lookups_agree_with_the_oracle(
        routes in prop::collection::vec(route(), 1..12),
        probes in prop::collection::vec(concrete(), 1..16),
    ) {
        let (api, _) = compile(&routes);
        for (m, path) in &probes {
            let canonical = format!("/{}", path.join("/"));
            let got = match api.route(METHODS[*m].as_str().as_bytes(), b"api.example.com", &canonical) {
                RouteLookup::Matched { operation, .. } => {
                    Some(api.operations[operation].id.trim_start_matches("op").parse::<usize>().unwrap())
                }
                RouteLookup::NotFound => None,
            };
            prop_assert_eq!(got, oracle(&routes, *m, path), "{} {}", METHODS[*m].as_str(), canonical);
        }
    }
}
