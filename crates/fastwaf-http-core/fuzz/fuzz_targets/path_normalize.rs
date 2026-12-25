//! Path normalisation on arbitrary text: the result is stable, has no dot or empty segment,
//! and is a path the HTTP library accepts unchanged.

#![no_main]

use fastwaf_http_core::PathOptions;
use fastwaf_http_core::path::normalize_path;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (bool, &str)| {
    let options = PathOptions {
        keep_encoded_slash: input.0,
    };
    let Ok(path) = normalize_path(input.1, options) else {
        return;
    };
    assert_eq!(normalize_path(&path, options).as_ref(), Ok(&path));
    assert!(path.starts_with('/') && !path.contains("//"));
    assert!(path.split('/').all(|s| s != "." && s != ".."));
    let parsed: http::uri::PathAndQuery = path.parse().expect("a valid path");
    assert_eq!(parsed.as_str(), path);
});
