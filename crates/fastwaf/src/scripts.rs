//! `fastwaf scripts`: the scripts of the pages that `pageScripts` watches, from every pod that
//! inspects traffic, as a table, as JSON or as a draft of `pageScripts.scripts`.

use std::collections::BTreeSet;
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use fastwaf_core::scripts::{PageScript, ScriptListing, Scripts};
use fastwaf_dataplane::live;
use serde_json::{Value, json};

use crate::apis::{SourceArgs, print, read_all};
use crate::tooling::printable;

/// Output of `fastwaf scripts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Output {
    /// One line per script.
    Table,
    /// Everything that was recorded; `--add` reads it.
    Json,
    /// Entries for `pageScripts.scripts` of scripts that are not on the list.
    Yaml,
}

/// `fastwaf scripts` flags.
#[derive(Debug, Clone, Args)]
pub struct ScriptsArgs {
    /// Only policies whose `namespace/name` contains this.
    #[arg(long)]
    pub policy: Option<String>,
    /// Only scripts that are not on the list of the policy.
    #[arg(long)]
    pub unlisted: bool,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "table")]
    pub output: Output,
    /// Where to read.
    #[command(flatten)]
    pub source: SourceArgs,
}

fn table(l: &ScriptListing) -> String {
    let time = |ms: u64| {
        chrono::DateTime::from_timestamp_millis(i64::try_from(ms).unwrap_or(0))
            .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default()
    };
    let head = [
        "LISTED AS",
        "INTEGRITY",
        "PAGES",
        "FIRST SEEN",
        "LAST SEEN",
        "PAGE",
        "POLICY",
        "SCRIPT",
    ];
    let mut rows = vec![head.map(str::to_owned)];
    rows.extend(l.scripts.iter().map(|s| {
        [
            printable(s.name.as_deref().unwrap_or("-")).into_owned(),
            if s.integrity { "yes" } else { "no" }.to_owned(),
            s.pages.to_string(),
            time(s.first_seen_ms),
            time(s.last_seen_ms),
            printable(&s.page).into_owned(),
            printable(&s.policy).into_owned(),
            printable(&s.source).into_owned(),
        ]
    }));
    let widths: Vec<usize> = (0..7)
        .map(|c| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0))
        .collect();
    let mut out = String::new();
    for r in &rows {
        for (cell, w) in r.iter().zip(&widths) {
            out.push_str(&format!("{cell:<w$}  "));
        }
        out.push_str(&r[7]);
        out.push('\n');
    }
    out
}

/// A name for an entry: the host and the file of the script.
fn name(s: &PageScript, taken: &mut BTreeSet<String>) -> String {
    let text = match s.source.strip_prefix("https://") {
        Some(u) => {
            let host = u.split('/').next().unwrap_or_default();
            let file = u.rsplit('/').next().unwrap_or_default();
            format!("{host}-{file}")
        }
        None => "inline".to_owned(),
    };
    let mut base = String::new();
    for c in text.chars().take(50) {
        if c.is_ascii_alphanumeric() {
            base.push(c.to_ascii_lowercase());
        } else if !base.is_empty() && !base.ends_with('-') {
            base.push('-');
        }
    }
    let base = base.trim_end_matches('-');
    let base = if base.is_empty() { "script" } else { base };
    let mut out = base.to_owned();
    let mut n = 2;
    while !taken.insert(out.clone()) {
        out = format!("{base}-{n}");
        n += 1;
    }
    out
}

/// Entries for the scripts that have none.
fn draft(l: &ScriptListing) -> Result<Value, String> {
    let policies: BTreeSet<&str> = l.scripts.iter().map(|s| s.policy.as_str()).collect();
    if policies.len() > 1 {
        let all: Vec<_> = policies.into_iter().collect();
        return Err(format!(
            "a list belongs to one policy; choose one with --policy: {}",
            all.join(", ")
        ));
    }
    let mut taken: BTreeSet<String> = l.scripts.iter().filter_map(|s| s.name.clone()).collect();
    let mut seen = BTreeSet::new();
    let mut scripts = Vec::new();
    for s in l.scripts.iter().filter(|s| s.name.is_none()) {
        if !seen.insert(&s.source) {
            continue;
        }
        let mut entry = json!({"name": name(s, &mut taken), "reason": "TODO"});
        if let Some(h) = s.source.strip_prefix("sha256-") {
            entry["sha256"] = json!([h]);
        } else if s.source.starts_with("https://") {
            // The list leaves out the query, which a `*` stands for.
            entry["url"] = json!(format!("{}*", s.source));
        } else {
            eprintln!("not in the draft: {}", printable(&s.source));
            continue;
        }
        scripts.push(entry);
    }
    if scripts.is_empty() {
        return Err("no scripts are missing from the list".into());
    }
    Ok(json!({"pageScripts": {"scripts": scripts}}))
}

async fn run(args: &ScriptsArgs) -> Result<String, String> {
    let mut all = Scripts::default();
    read_all(&args.source, live::SCRIPTS_PATH, |l| all.extend(l)).await?;
    let mut l = all.listing();
    l.scripts.retain(|s| {
        args.policy.as_ref().is_none_or(|p| s.policy.contains(p))
            && !(args.unlisted && s.name.is_some())
    });
    if l.dropped > 0 {
        eprintln!(
            "{} scripts are missing: the pods had no room for more; an inline script that differs on each page counts every time",
            l.dropped
        );
    }
    match args.output {
        Output::Table if l.scripts.is_empty() => {
            eprintln!(
                "no scripts; does a policy have pageScripts, and were its pages opened since the pods started?"
            );
            Ok(String::new())
        }
        Output::Table => Ok(table(&l)),
        Output::Json => serde_json::to_string_pretty(&l)
            .map(|t| crate::tooling::printable_json(t) + "\n")
            .map_err(|e| e.to_string()),
        Output::Yaml => serde_saphyr::to_string(&draft(&l)?).map_err(|e| e.to_string()),
    }
}

/// Runs `fastwaf scripts`: exit 0, 1 when nothing can be read or the draft cannot be made.
pub fn run_scripts(args: &ScriptsArgs) -> ExitCode {
    print(run(args))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_has_an_entry_for_each_missing_script() {
        let l: ScriptListing = serde_json::from_value(json!({"scripts": [
            {"policy": "shop/pay", "page": "/pay", "source": "https://js.example.com/v3/card.js", "pages": 3,
             "firstSeenMs": 1, "lastSeenMs": 1_798_000_000_000_u64},
            {"policy": "shop/pay", "page": "/cart", "source": "https://js.example.com/v3/card.js", "pages": 1,
             "firstSeenMs": 1, "lastSeenMs": 1},
            {"policy": "shop/pay", "page": "/pay", "source": "sha256-AAAA", "pages": 3, "firstSeenMs": 1, "lastSeenMs": 1},
            {"policy": "shop/pay", "page": "/pay", "source": "https://ok.example/a.js", "name": "ok", "integrity": true,
             "pages": 3, "firstSeenMs": 1, "lastSeenMs": 1},
            {"policy": "shop/pay", "page": "/pay", "source": "unreadable", "pages": 1, "firstSeenMs": 1, "lastSeenMs": 1}
        ]}))
        .unwrap();
        assert_eq!(
            draft(&l).unwrap(),
            json!({"pageScripts": {"scripts": [
                {"name": "js-example-com-card-js", "url": "https://js.example.com/v3/card.js*", "reason": "TODO"},
                {"name": "inline", "sha256": ["AAAA"], "reason": "TODO"}
            ]}})
        );
        let t = table(&l);
        assert!(t.contains("2026-12-23") && t.lines().count() == 6, "{t}");
        let mut two = l.clone();
        two.scripts[0].policy = "shop/other".into();
        assert!(draft(&two).unwrap_err().contains("--policy"));
    }
}
