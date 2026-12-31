//! Exclusions with `fields`: they take the named fields away from the rules they name, and
//! nothing else. Each rule kind, each way to name a rule and each place in a request.

use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, Finding, GatewayKind, HeaderList, Phases, PluginRegistry,
    RequestHead, RequestId, Step, TxMeta, Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{ExclusionIr, PatchStage, PolicyIr, RuleSet, VirtualPatchIr};
use fastwaf_rules::crs::load_crs_v4_31_0;
use fastwaf_rules::{LoadLimits, load_rule_set_yaml};

const SQLI: &str = "1' UNION SELECT password FROM users--";

fn crs() -> RuleSet {
    load_crs_v4_31_0().expect("crs loads").rule_set
}

/// One rule per operator family, each with the field kinds of a request.
fn own_rules() -> RuleSet {
    let targets = "[query.values, headers.values, cookies.values, body.freeText]";
    let rule = |id: &str, op: &str| {
        format!(
            "  - {{id: {id}, family: custom, paranoia: 1, severity: critical, targets: {targets}, \
             transforms: [lowercase], match: {op}, tags: [team-a]}}\n"
        )
    };
    let yaml = [
        rule("rx", "{rx: 'needle[0-9]'}"),
        rule("pm", "{pm: [needle7, other]}"),
        rule("contains", "{contains: needle7}"),
        rule("begins", "{beginsWith: needle7}"),
        rule("ends", "{endsWith: ' union select password from users--'}"),
        rule("detect", "{detect: sqli}"),
        rule("length", "{lengthGt: 40}"),
        rule(
            "chain",
            "{allOf: [{rx: 'needle'}, {pm: [union]}, {not: {rx: 'harmless'}}]}",
        ),
    ]
    .concat();
    load(&yaml)
}

fn load(rules: &str) -> RuleSet {
    let yaml = format!(
        "apiVersion: {}\nkind: {}\nmetadata: {{name: own, version: 1.0.0}}\nrules:\n{rules}",
        fastwaf_rules::API_VERSION,
        fastwaf_rules::KIND
    );
    match load_rule_set_yaml(yaml.as_bytes(), &LoadLimits::default()) {
        Ok(l) => l.rule_set,
        Err(d) => panic!("{d:?}"),
    }
}

const OWN: [&str; 8] = [
    "rx", "pm", "contains", "begins", "ends", "detect", "length", "chain",
];
/// Matches every rule of [`own_rules`].
const NEEDLE: &str = "needle7 ' or 1=1 union select password from users--";

fn policy(rules: RuleSet, f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let mut store = ObjectStore::new();
    let digest = store.add_rule_set(rules).unwrap();
    let mut ir = PolicyIr::with_defaults(digest);
    if cfg!(debug_assertions) {
        ir.timeouts.request_cpu_budget_ms = 60_000;
    }
    f(&mut ir);
    Arc::new(
        compile_policy(
            &ir,
            &store,
            &PluginRegistry::new(),
            &CompileLimits::default(),
        )
        .unwrap_or_else(|d| panic!("policy compiles: {d:?}")),
    )
}

fn exclusion(rule_ids: &[&str], tags: &[&str], fields: &[&str]) -> ExclusionIr {
    let own = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect();
    ExclusionIr {
        name: "note".into(),
        comment: "free text".into(),
        rule_ids: own(rule_ids),
        tags: own(tags),
        operations: vec![],
        paths: vec![],
        fields: own(fields),
    }
}

fn run(
    p: &Arc<CompiledPolicy>,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<(&str, &[u8])>,
) -> (Verdict, Vec<Finding>) {
    let mut h = HeaderList::new();
    for (n, v) in headers {
        h.push((*n).to_owned(), (*v).to_owned());
    }
    if let Some((ct, b)) = body {
        h.push("content-type", ct.to_owned());
        h.push("content-length", b.len().to_string());
    }
    let head = RequestHead {
        method: if body.is_some() { b"POST" } else { b"GET" },
        path_and_query: path.as_bytes(),
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &h,
        client_ip: Some("203.0.113.9".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_none(),
    };
    let mut tx = Transaction::new(
        p.clone(),
        TxMeta {
            request_id: RequestId::parse(b"excl").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body.map_or(&[], |b| b.1),
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let Step::Done(v) = step else {
        panic!("no verdict")
    };
    (v, tx.findings().iter().cloned().collect())
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// `excluded_by` of the findings of a rule.
fn of(found: &[Finding], rule: &str) -> Vec<bool> {
    found
        .iter()
        .filter(|f| f.rule.as_deref() == Some(rule))
        .map(|f| f.excluded_by.is_some())
        .collect()
}

type Send = fn(&Arc<CompiledPolicy>, &str, &str) -> (Verdict, Vec<Finding>);

/// A request that carries `note` in the excluded field and `other` in another field.
struct Place {
    name: &'static str,
    field: &'static str,
    send: Send,
}

fn places() -> Vec<Place> {
    vec![
        Place {
            name: "query, excluded first",
            field: "/query/note",
            send: |p, n, o| {
                run(
                    p,
                    &format!("/x?note={}&other={}", enc(n), enc(o)),
                    &[],
                    None,
                )
            },
        },
        Place {
            name: "query, excluded last",
            field: "/query/note",
            send: |p, n, o| {
                run(
                    p,
                    &format!("/x?other={}&note={}", enc(o), enc(n)),
                    &[],
                    None,
                )
            },
        },
        Place {
            name: "header",
            field: "/header/x-note",
            send: |p, n, o| run(p, "/x", &[("x-note", n), ("x-other", o)], None),
        },
        Place {
            name: "query and header",
            field: "/query/note",
            send: |p, n, o| run(p, &format!("/x?note={}", enc(n)), &[("x-other", o)], None),
        },
        Place {
            name: "query and JSON body",
            field: "/query/note",
            send: |p, n, o| {
                let b = format!("{{\"other\":\"{o}\"}}");
                run(
                    p,
                    &format!("/x?note={}", enc(n)),
                    &[],
                    Some(("application/json", b.as_bytes())),
                )
            },
        },
        Place {
            name: "JSON body, excluded first",
            field: "/body/note",
            send: |p, n, o| {
                let b = format!("{{\"note\":\"{n}\",\"list\":[1,{{\"other\":\"{o}\"}}]}}");
                run(p, "/x", &[], Some(("application/json", b.as_bytes())))
            },
        },
        Place {
            name: "JSON body, excluded last",
            field: "/body/note",
            send: |p, n, o| {
                let b = format!("{{\"other\":\"{o}\",\"note\":\"{n}\"}}");
                run(p, "/x", &[], Some(("application/json", b.as_bytes())))
            },
        },
        Place {
            name: "form body",
            field: "/body/note",
            send: |p, n, o| {
                let b = format!("note={}&other={}", enc(n), enc(o));
                run(
                    p,
                    "/x",
                    &[],
                    Some(("application/x-www-form-urlencoded", b.as_bytes())),
                )
            },
        },
        Place {
            name: "NDJSON body",
            field: "/body/*/note",
            send: |p, n, o| {
                let b = format!("{{\"note\":\"{n}\"}}\n{{\"other\":\"{o}\"}}\n");
                run(p, "/x", &[], Some(("application/x-ndjson", b.as_bytes())))
            },
        },
        Place {
            name: "multipart body",
            field: "/body/note",
            send: |p, n, o| {
                let part = |k: &str, v: &str| {
                    format!("--XyZ\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                };
                let b = format!("{}{}--XyZ--\r\n", part("note", n), part("other", o));
                run(
                    p,
                    "/x",
                    &[],
                    Some(("multipart/form-data; boundary=XyZ", b.as_bytes())),
                )
            },
        },
        Place {
            name: "XML body",
            field: "/body/r/note",
            send: |p, n, o| {
                let b = format!("<r><note>{n}</note><other>{o}</other></r>");
                run(p, "/x", &[], Some(("application/xml", b.as_bytes())))
            },
        },
    ]
}

/// For each place: the excluded field alone passes with an excluded finding, the other field is
/// found with the same payload in the excluded one or without it.
fn check(rules: &RuleSet, ids: &[&str], tags: &[&str], watch: &[&str], payload: &str) {
    // The rules of the CRS do not read `x-note` and `x-other`.
    let own = rules.rules.len() == OWN.len();
    for place in places() {
        if !own && place.name.contains("header") {
            continue;
        }
        let p = policy(rules.clone(), |ir| {
            ir.exclusions = vec![exclusion(ids, tags, &[place.field])];
        });
        let at = place.name;
        let (v, found) = (place.send)(&p, payload, "x");
        for r in watch {
            assert_eq!(of(&found, r), [true], "{at}: {r}, excluded field");
        }
        assert_eq!(v.score, 0, "{at}: {found:?}");
        let (v, found) = (place.send)(&p, "x", payload);
        for r in watch {
            assert_eq!(of(&found, r), [false], "{at}: {r}, other field");
        }
        assert_eq!(v.action, Action::Block, "{at}");
        let (v, found) = (place.send)(&p, payload, payload);
        for r in watch {
            let mut o = of(&found, r);
            o.sort_unstable();
            // The other field may come first; then the rule is done.
            assert!(o == [false] || o == [false, true], "{at}: {r}: {o:?}");
        }
        assert_eq!(v.action, Action::Block, "{at}");
    }
}

#[test]
fn every_operator_still_finds_the_other_field() {
    check(&own_rules(), &OWN, &[], &OWN, NEEDLE);
}

#[test]
fn rules_named_by_family_or_tag() {
    check(&own_rules(), &[], &["family/custom"], &OWN, NEEDLE);
    check(&own_rules(), &[], &["team-a"], &OWN, NEEDLE);
}

#[test]
fn the_rules_of_the_crs() {
    check(&crs(), &[], &["family/sqli"], &["942100", "942190"], SQLI);
}

#[test]
fn cookies() {
    let mut rules = own_rules();
    for r in &mut rules.rules {
        r.targets = vec!["cookies.values".into()];
    }
    let p = policy(rules, |ir| {
        ir.exclusions = vec![exclusion(&["contains"], &[], &["/cookie/note"])];
    });
    for (c, want) in [
        ("note=needle7", &[true][..]),
        ("note=needle7; other=needle7", &[true, false]),
        ("other=needle7; note=needle7", &[false]),
        ("Note=needle7", &[false]),
    ] {
        let (_, found) = run(&p, "/x", &[("cookie", c)], None);
        assert_eq!(of(&found, "contains"), want, "{c}");
    }
}

#[test]
fn an_excluded_match_is_reported_once_per_rule() {
    let p = policy(own_rules(), |ir| {
        ir.exclusions = vec![exclusion(&["contains"], &[], &["/body/notes"])];
    });
    let notes = vec!["\"needle7\""; 200].join(",");
    let (v, found) = run(
        &p,
        "/x",
        &[],
        Some((
            "application/json",
            format!("{{\"notes\":[{notes}],\"other\":\"needle7\"}}").as_bytes(),
        )),
    );
    assert_eq!(of(&found, "contains"), [true, false]);
    assert_eq!(v.action, Action::Block);
}

#[test]
fn a_repeated_value_is_judged_in_each_field() {
    let p = policy(own_rules(), |ir| {
        ir.exclusions = vec![exclusion(&OWN, &[], &["/body/a", "/body/b"])];
    });
    let body = format!("{{\"a\":\"{NEEDLE}\",\"b\":\"{NEEDLE}\",\"c\":\"{NEEDLE}\"}}");
    let (_, found) = run(&p, "/x", &[], Some(("application/json", body.as_bytes())));
    for r in OWN {
        assert_eq!(of(&found, r), [true, false], "{r}");
    }
}

#[test]
fn exclusions_without_fields_cover_the_request() {
    for (ids, tags) in [(&["contains"][..], &[][..]), (&[], &["team-a"])] {
        let p = policy(own_rules(), |ir| {
            let mut e = exclusion(ids, tags, &[]);
            e.name = "reports".into();
            e.paths = vec!["/reports/*".into()];
            ir.exclusions = vec![exclusion(&["contains"], &[], &["/query/a"]), e];
        });
        let query = "a=needle7&b=needle7";
        let (_, found) = run(
            &p,
            &format!("/reports/1?{query}"),
            &[("x-y", "needle7")],
            None,
        );
        assert_eq!(of(&found, "contains"), [true]);
        let (_, found) = run(&p, &format!("/other?{query}"), &[], None);
        assert_eq!(of(&found, "contains"), [true, false]);
    }
}

/// `query.raw` and `uri.raw` hold the excluded parameter as well.
#[test]
fn raw_views_of_the_query_follow_the_exclusion() {
    for raw in ["query.raw", "uri.raw"] {
        let rules = load(&format!(
            "  - {{id: raw, family: custom, paranoia: 1, severity: critical, \
             targets: [query.values, {raw}, body.freeText], transforms: [urlDecodeUni], match: {{contains: needle7}}, tags: []}}\n"
        ));
        let p = policy(rules, |ir| {
            ir.exclusions = vec![exclusion(&["raw"], &[], &["/query/note"])];
        });
        for (path, counts) in [
            ("/x?note=needle7", false),
            ("/x?a=1&no%74e=%6eeedle7&b=2", false),
            ("/x?note=needle7&other=needle7", true),
            ("/x?note=needle7&needle7", true),
            ("/x?note=needle7&needle7=1", true),
        ] {
            let (v, found) = run(&p, path, &[], None);
            assert_eq!(of(&found, "raw").contains(&false), counts, "{raw} {path}");
            assert_eq!(v.action == Action::Block, counts, "{raw} {path}");
            assert!(of(&found, "raw").contains(&true), "{raw} {path}");
        }
        // The rule still looks at the body.
        let body = Some(("application/json", &b"{\"a\":\"needle7\"}"[..]));
        let (v, _) = run(&p, "/x?note=needle7", &[], body);
        assert_eq!(v.action, Action::Block, "{raw}");
    }
    let p = policy(own_rules(), |_| {});
    assert_eq!(run(&p, "/x?a=needle7", &[], None).0.action, Action::Block);
}

#[test]
fn a_patch_that_blocks_is_not_excluded_and_one_that_counts_is_judged_by_field() {
    let rule = |id: &str| {
        let mut r = own_rules()
            .rules
            .into_iter()
            .find(|r| r.id == "contains")
            .unwrap();
        r.id = id.into();
        r
    };
    let patch = |id: &str, stage: PatchStage| VirtualPatchIr {
        id: id.into(),
        comment: "test".into(),
        owner: None,
        expires: None,
        stage,
        scope: None,
        rule: rule(id),
    };
    for stage in [PatchStage::Block, PatchStage::Count] {
        let p = policy(crs(), |ir| {
            ir.virtual_patches = vec![patch("vp-1", stage)];
            ir.exclusions = vec![exclusion(&["vp-1"], &[], &["/query/note"])];
        });
        let (v, found) = run(&p, "/x?note=needle7&other=needle7", &[], None);
        if stage == PatchStage::Block {
            assert_eq!(v.action, Action::Block);
        } else {
            assert_eq!(of(&found, "vp-1"), [true, false]);
        }
    }
}

/// Decoding problems are reported for one field per request.
#[test]
fn decoding_problems_of_other_fields_are_reported() {
    let p = |field: &str| {
        policy(crs(), |ir| {
            ir.exclusions = vec![exclusion(
                &[
                    "query.invalidEscape",
                    "form.invalidEscape",
                    "ndjson.invalidLine",
                ],
                &[],
                &[field],
            )];
        })
    };
    let q = p("/query/note");
    let score = |r: (Verdict, Vec<Finding>)| r.0.score;
    assert_eq!(score(run(&q, "/x?note=%zz", &[], None)), 0);
    assert_eq!(
        score(run(&q, "/x?note=%zz&other=%zz&third=%zz", &[], None)),
        3
    );
    let b = p("/body/note");
    let form = |body: &str| {
        score(run(
            &b,
            "/x",
            &[],
            Some(("application/x-www-form-urlencoded", body.as_bytes())),
        ))
    };
    assert_eq!(form("note=%zz"), 0);
    assert_eq!(form("note=%zz&other=%zz&third=%zz"), 3);
    let l = p("/body/0");
    let lines = |body: &str| {
        score(run(
            &l,
            "/x",
            &[],
            Some(("application/x-ndjson", body.as_bytes())),
        ))
    };
    assert_eq!(lines("oops\n{\"a\":1}\n"), 0);
    assert_eq!(lines("oops\noops\noops\n"), 3);
}
