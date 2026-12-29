use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use telegraph::config::{address, duration, parse, size, Check, Tracing, TracingFile};

fn env(name: &str) -> Option<String> {
    (name == "TOKEN").then(|| "s3cret".to_string())
}

/// What `use_it` gives, or everything that it found wrong.
fn check<T>(use_it: impl FnOnce(&mut Check) -> T) -> Result<T, String> {
    let mut check = Check::new(&env);
    let value = use_it(&mut check);
    check.finish(value).map_err(|errors| errors.to_string())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    tracing: TracingFile,
}

fn tracing(yaml: &str) -> Result<Option<Tracing>, String> {
    let file: File = parse(&format!("tracing: {yaml}")).unwrap();
    check(|check| check.tracing(file.tracing))
}

#[test]
fn a_mistake_in_the_form_says_where_but_does_not_quote_the_file() {
    for text in [
        "literal-secret: 1",
        "tracing: { sample: literal-secret }",
        "tracing: { endpoint: literal-secret, headers: [ }",
    ] {
        let problem = parse::<File>(text).unwrap_err().to_string();
        assert!(problem.contains("line 1"), "{problem}");
    }
    let problem = parse::<File>("tracing: { endpoint: literal-secret, headers: [ }");
    assert!(!problem.unwrap_err().to_string().contains("literal-secret"));
}

#[test]
fn variables_and_files_are_put_in_place() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("key");
    // What is put in place is not looked through again.
    std::fs::write(&path, "a ${TOKEN}\r\n").unwrap();
    let text = format!("x ${{TOKEN}} ${{file:{}}} $y", path.display());
    let read = check(|check| check.text("f", &text)).unwrap();
    assert_eq!(read.as_deref(), Some("x s3cret a ${TOKEN} $y"));
    for (text, problem) in [
        ("${NONE}", "f: `NONE` is not set"),
        ("${TOKEN", "f: `${` is never closed"),
        ("${file:/no/such}", "f: cannot read `/no/such`"),
    ] {
        let found = check(|check| check.text("f", text)).unwrap_err();
        assert!(found.starts_with(problem), "{found}");
    }
}

#[test]
fn every_mistake_is_reported() {
    let problems = check(|check| {
        check.text("a", "${NONE}");
        check.token("b", "");
        check.value("c", Some("5".into()), Duration::ZERO, duration);
    });
    assert_eq!(
        problems.unwrap_err(),
        "a: `NONE` is not set\nb: must not be empty\nc: `5` is not a duration such as 500ms, 5s or 7d"
    );
}

#[test]
fn no_mistake_shows_what_a_variable_held() {
    for (field, problem) in [
        check(|c| {
            c.value("value", Some("${TOKEN}".into()), 1, size);
        }),
        check(|c| {
            c.value(
                "address",
                Some("${TOKEN}".into()),
                ([0, 0, 0, 0], 1).into(),
                address,
            );
        }),
        check(|c| {
            c.url("host", "${TOKEN}");
        }),
        check(|c| {
            c.url("scheme", "${TOKEN}://host/");
        }),
        check(|c| {
            c.url("password", "http://user:${TOKEN}@host/");
        }),
        check(|c| {
            let headers = BTreeMap::from([("a".to_string(), "${TOKEN}\n".to_string())]);
            c.headers("at", headers);
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let problem = problem.expect_err(&format!("{field} was accepted"));
        assert!(!problem.contains("s3cret"), "{problem}");
    }
}

#[test]
fn an_absent_value_has_its_default() {
    let of = |text: Option<&str>| check(|check| check.value("f", text.map(Into::into), 7, size));
    assert_eq!(of(None), Ok(7));
    assert_eq!(of(Some("2KiB")), Ok(2048));
}

#[test]
fn durations_and_sizes_need_a_known_unit() {
    for (text, millis) in [
        ("0s", 0),
        ("500ms", 500),
        ("5s", 5000),
        ("2m", 120_000),
        ("1h", 3_600_000),
        ("7d", 604_800_000),
    ] {
        assert_eq!(duration(text), Ok(Duration::from_millis(millis)));
    }
    for (text, bytes) in [("1B", 1), ("64KiB", 65_536), ("3GiB", 3 << 30)] {
        assert_eq!(size(text), Ok(bytes));
    }
    for wrong in [
        "",
        "5",
        "s",
        "-1s",
        "1.5s",
        "5 s",
        "5S",
        "99999999999999999d",
    ] {
        assert!(duration(wrong).is_err(), "{wrong}");
    }
    for wrong in ["", "5", "0B", "1KB", "1kib", "99999999999999999GiB"] {
        assert!(size(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn a_url_needs_a_scheme_and_a_host_and_holds_no_password() {
    let url = |text: &str| check(|check| check.url("f", text));
    for right in ["http://a", "https://a.example:8443/b?c=d", "http://[::1]/"] {
        assert_eq!(url(right).unwrap().unwrap(), right);
    }
    for wrong in [
        "",
        "a",
        "/a",
        "a:80",
        "http:///a",
        "ftp://a/",
        "http://u:p@a/",
        "http://u@a/",
        "http://a b/",
    ] {
        assert!(url(wrong).unwrap_err().starts_with("f: "), "{wrong}");
    }
}

#[test]
fn headers_are_checked() {
    let headers = |name: &str, value: &str| {
        let raw = BTreeMap::from([(name.to_string(), value.to_string())]);
        check(|check| check.headers("at", raw))
    };
    let read = headers("Authorization", "Bearer ${TOKEN}").unwrap();
    assert_eq!(read["Authorization"], "Bearer s3cret");
    for (name, value, problem) in [
        ("", "x", "not a valid header name"),
        ("a b", "x", "not a valid header name"),
        ("a", "x\ny", "control character"),
        ("a", "${NONE}", "`NONE` is not set"),
        ("Host", "x", "cannot be set"),
        ("content-length", "1", "cannot be set"),
        ("Transfer-Encoding", "x", "cannot be set"),
        ("connection", "close", "cannot be set"),
    ] {
        let found = headers(name, value).unwrap_err();
        assert!(
            found.starts_with(&format!("at.headers.{name}: ")),
            "{found}"
        );
        assert!(found.contains(problem), "{found}");
    }
}

#[test]
fn tracing_is_off_until_it_has_an_endpoint() {
    assert_eq!(tracing("{}"), Ok(None));
    assert_eq!(tracing("{ sample: 1 }"), Ok(None));
    let on = tracing("{ endpoint: 'http://a/v1/traces', headers: { k: '${TOKEN}' } }");
    let on = on.unwrap().unwrap();
    assert_eq!(on.endpoint, "http://a/v1/traces");
    assert!((on.sample - 0.1).abs() < 1e-9);
    assert_eq!(on.headers["k"], "s3cret");
    for (wrong, field) in [
        ("{ endpoint: 'a:4318' }", "tracing.endpoint: "),
        ("{ endpoint: 'http://a', sample: 2 }", "tracing.sample: "),
        ("{ endpoint: 'http://a', sample: .nan }", "tracing.sample: "),
        (
            "{ endpoint: 'http://a', headers: { host: b } }",
            "tracing.headers.host: ",
        ),
    ] {
        assert!(tracing(wrong).unwrap_err().starts_with(field), "{wrong}");
    }
}

#[test]
fn the_stationmaster_section_is_checked() {
    #[derive(serde::Deserialize)]
    struct File {
        stationmaster: Option<telegraph::config::StationmasterFile>,
    }
    let read = |yaml: &str| {
        let file: File = telegraph::config::parse(yaml).unwrap();
        let none = |_: &str| None;
        let mut check = telegraph::config::Check::new(&none);
        let settings = check.stationmaster(file.stationmaster);
        check.finish(settings)
    };
    assert_eq!(read("{}").unwrap(), None);
    let key = "ab".repeat(32);
    let good =
        format!("stationmaster: {{ url: 'http://s:8060', public_key: {key}, max_age: 24h }}");
    let settings = read(&good).unwrap().unwrap();
    assert_eq!(
        settings.max_age,
        Some(std::time::Duration::from_secs(86_400))
    );
    assert_eq!(settings.public_key.to_string(), key);
    let bad = "stationmaster: { url: s, public_key: ab, max_age: soon, name: a/b }";
    let problems = read(bad).unwrap_err().to_string();
    for field in ["url", "public_key", "max_age", "name"] {
        assert!(
            problems.contains(&format!("stationmaster.{field}")),
            "{problems}"
        );
    }
}

#[test]
fn documents_are_read_one_by_one_with_their_lines() {
    let text = "# about them\n---\nkind: Function\nname: a\n---\n\n# the second\nname: b\n---\n";
    let all = telegraph::config::documents(text).unwrap();
    let lines: Vec<_> = all.iter().map(|one| one.line).collect();
    assert_eq!(lines, [3, 8]);
    assert_eq!(all[0].fields["kind"], "Function");
    assert_eq!(all[1].fields["name"], "b");
    // A mistake is named with its line in the file, not in its document.
    let problem = telegraph::config::documents("name: a\n---\nname: b\n  wrong: [\n").unwrap_err();
    assert!(
        problem.contains("line 5") || problem.contains("line 4"),
        "{problem}"
    );
}

#[test]
fn the_signalbox_section_says_whom_to_follow() {
    let key = telegraph::identity::Key::open(&tempfile::tempdir().unwrap().path().join("k"))
        .unwrap()
        .public()
        .to_string();
    let read = |url: &str, public_key: &str, connected: bool| {
        let text = format!("url: '{url}'\npublic_key: '{public_key}'\n");
        let file: telegraph::config::SignalboxFile = telegraph::config::parse(&text).unwrap();
        let mut check = telegraph::config::Check::new(&|_| None);
        let signalbox = check.signalbox(Some(file), connected);
        check
            .finish(signalbox)
            .map_err(|problems| problems.to_string())
    };
    let signalbox = read("http://signalbox:8050", &key, true).unwrap().unwrap();
    assert_eq!(signalbox.url.to_string(), "http://signalbox:8050/");
    assert_eq!(signalbox.public_key.to_string(), key);

    let alone = read("http://signalbox:8050", &key, false).unwrap_err();
    assert!(
        alone.contains("signalbox: needs the `stationmaster` section"),
        "{alone}"
    );
    let wrong = read("signalbox", "no key", true).unwrap_err();
    assert!(wrong.contains("signalbox.url"), "{wrong}");
    assert!(wrong.contains("signalbox.public_key"), "{wrong}");
}
