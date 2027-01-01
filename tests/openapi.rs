//! The document of an API, as every component reads it.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use telegraph::openapi::{operations, parse, LARGEST};

#[test]
fn a_document_is_read_as_yaml_1_2() {
    let read = parse("a: no\nb: on\nc: 0o17\nd: 1\ne: true\nn: y\n").unwrap();
    assert_eq!(read["a"], "no");
    assert_eq!(read["b"], "on");
    assert_eq!(read["d"], 1);
    assert_eq!(read["e"], true);
    assert_eq!(read["n"], "y");
}

/// One component passes on what it read, and the next must not see anything else.
#[test]
fn what_was_read_is_read_the_same_again() {
    let text = "openapi: 3.1.0\n\
        x: { a: no, b: '1', c: 1.0, d: 1e3, e: ~, f: 0o17, g: 2027-01-01, h: \"\\u2028 \\0 é 😀\" }\n\
        z: |\n  two\n  lines\n'on': 12345678901234567890\n\"a: b #\": '- ? :'\n";
    let first = parse(text).unwrap();
    assert_eq!(parse(&first.to_string()).as_ref(), Ok(&first));
    // What YAML cannot hold unescaped is refused, and not changed.
    let first = parse("a: \"\\x7f\"").unwrap();
    assert!(parse(&first.to_string()).is_err());
}

#[test]
fn a_document_that_can_be_read_in_two_ways_is_refused() {
    for text in [
        "a: 1\na: 2\n",
        "{\"access\": \"stationmaster\", \"access\": \"public\"}",
        "a: 1\n---\na: 2\n",
    ] {
        assert!(parse(text).is_err(), "{text}");
    }
}

/// A few of them make a short text a huge document, and `$ref` is there for what is used twice.
#[test]
fn aliases_are_refused() {
    let long = "x".repeat(100_000);
    let many = vec!["*a"; 50_000].join(", ");
    for text in [
        "a: &a 1\nb: *a\n",
        "a: &a { b: 1 }\nc: { <<: *a }\n",
        &format!("a: &a {long}\nb: [{many}]\n"),
    ] {
        let start = Instant::now();
        let problem = parse(text).unwrap_err();
        assert!(problem.contains("$ref"), "{problem}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    // An anchor that nothing uses does no harm.
    assert_eq!(parse("a: &a 1\n"), Ok(json!({ "a": 1 })));
}

#[test]
fn a_document_cannot_use_up_the_memory_or_the_stack() {
    for deep in ["[", "{a: ", "- "] {
        assert!(parse(&deep.repeat(100_000)).is_err(), "{deep}");
    }
    let large = "x".repeat(LARGEST + 1);
    assert!(parse(&large).unwrap_err().contains("512 KiB"));
}

#[test]
fn an_operation_has_what_is_written_for_all_and_its_own() {
    let document = json!({
        "x-marshalyard": { "function": "all", "timeout": "3s" },
        "paths": {
            "/items": {
                "x-marshalyard": { "function": "ignored" },
                "parameters": [],
                "get": { "operationId": "list", "x-marshalyard": { "access": "public" } },
                "post": { "x-marshalyard": { "access": "stationmaster", "function": "own" } },
            },
            "/bare": { "trace": {} },
            "x-other": { "get": {} },
        },
    });
    let mut all = operations(&document);
    all.sort_by_key(|one| (one.path, one.method));
    let shown: Vec<Value> = all
        .iter()
        .map(|one| json!([one.path, one.method, one.extension]))
        .collect();
    assert_eq!(
        Value::from(shown),
        json!([
            ["/bare", "trace", { "function": "all", "timeout": "3s" }],
            ["/items", "get", { "access": "public", "function": "all", "timeout": "3s" }],
            ["/items", "post", { "access": "stationmaster", "function": "own", "timeout": "3s" }],
        ])
    );
    assert_eq!(all[1].fields["operationId"], "list");
    // What has another form has no operations, and is for the component to refuse.
    for other in [
        json!([]),
        json!({ "paths": [] }),
        json!({ "paths": { "/a": 1 } }),
    ] {
        assert!(operations(&other).is_empty());
    }
}
