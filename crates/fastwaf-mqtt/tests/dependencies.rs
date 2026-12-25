//! GW-6: the decoder in the path is our own, and its normal dependencies are only `bytes` and
//! `thiserror`.

#[test]
fn gw6_normal_dependencies_are_bytes_and_thiserror_only() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("read Cargo.toml");
    let mut section = String::new();
    let mut deps = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line.trim_matches(|c| c == '[' || c == ']').to_owned();
            if section.starts_with("dependencies.") || section.starts_with("target.") {
                deps.push(section.clone());
            }
            continue;
        }
        if section == "dependencies"
            && let Some((name, _)) = line.split_once(['=', '.'])
            && !line.starts_with('#')
            && !name.trim().is_empty()
        {
            deps.push(name.trim().to_owned());
        }
    }
    deps.sort();
    assert_eq!(deps, vec!["bytes", "thiserror"]);
}
