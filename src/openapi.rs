//! The document of an API, as every component reads it. signalbox asks by it who may declare the API,
//! and gatehouse serves it: if they read it in two ways, one could open what nobody allowed.
//!
//! What a document may contain is not checked here. That is for gatehouse to say.

use serde_json::{Map, Value};

/// The most bytes of a document.
pub const LARGEST: usize = 512 << 10;

/// The keys of a path that are operations.
pub const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Where a document says what marshalyard is to do.
pub const EXTENSION: &str = "x-marshalyard";

/// Reads YAML or JSON. What comes out can be passed on as JSON: reading that gives the same, or is refused
/// because of a control character, which YAML has only escaped.
pub fn parse(text: &str) -> Result<Value, String> {
    if text.len() > LARGEST {
        return Err("is larger than 512 KiB".into());
    }
    // OpenAPI means YAML 1.2: `n`, `no` and `on` are texts. Snippets would quote the file.
    let options = serde_saphyr::options! {
        with_snippet: false,
        strict_booleans: true,
        // With them, a short text can become a huge document.
        alias_limits: serde_saphyr::alias_limits! { max_alias_expansions_per_anchor: 0 },
    };
    serde_saphyr::from_str_with_options(text, options).map_err(|problem| {
        let hint = match problem.without_snippet() {
            serde_saphyr::Error::AliasExpansionLimitExceeded { .. } => {
                "; aliases such as `*name` are not read, so use `$ref`"
            }
            _ => "",
        };
        format!("{problem}{hint}")
    })
}

/// One method of one path.
#[derive(Debug)]
pub struct Operation<'a> {
    pub path: &'a str,
    /// One of [`METHODS`].
    pub method: &'static str,
    /// All that is written for it.
    pub fields: &'a Map<String, Value>,
    /// As of [`extension`].
    pub extension: Map<String, Value>,
}

/// Every operation of a document.
pub fn operations(document: &Value) -> Vec<Operation<'_>> {
    let paths = document["paths"].as_object().into_iter().flatten();
    let paths = paths.filter(|(path, _)| !path.starts_with("x-"));
    let all = paths.flat_map(|(path, item)| {
        METHODS.into_iter().filter_map(move |method| {
            let fields = item.get(method)?.as_object()?;
            Some(Operation {
                path,
                method,
                fields,
                extension: extension(document, fields),
            })
        })
    });
    all.collect()
}

/// What `x-marshalyard` says about an operation: what it says for the whole document, and over that
/// what it says there.
pub fn extension(document: &Value, operation: &Map<String, Value>) -> Map<String, Value> {
    let mut all = Map::new();
    for written in [document.get(EXTENSION), operation.get(EXTENSION)] {
        all.extend(
            written
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        );
    }
    all
}
