use telegraph::trace::{trace_id, Context};

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const SPAN: &str = "00f067aa0ba902b7";

#[test]
fn a_valid_traceparent_is_read_and_written_back() {
    for (flags, sampled) in [("01", true), ("00", false)] {
        let text = format!("00-{TRACE}-{SPAN}-{flags}");
        let context = Context::parse(&text).unwrap();
        assert_eq!(context.sampled, sampled);
        assert_eq!(context.header(), text);
    }
}

#[test]
fn only_the_sampled_flag_is_kept() {
    // Other flags are not ours to pass on.
    let context = Context::parse(&format!("00-{TRACE}-{SPAN}-03")).unwrap();
    assert!(context.sampled);
    assert_eq!(context.header(), format!("00-{TRACE}-{SPAN}-01"));
    assert!(
        !Context::parse(&format!("00-{TRACE}-{SPAN}-02"))
            .unwrap()
            .sampled
    );
}

#[test]
fn a_later_version_may_have_more_fields_but_version_00_may_not() {
    assert!(Context::parse(&format!("01-{TRACE}-{SPAN}-01-more")).is_some());
    assert!(Context::parse(&format!("00-{TRACE}-{SPAN}-01-more")).is_none());
}

#[test]
fn anything_else_is_not_a_traceparent() {
    let zeros = "0".repeat(32);
    for text in [
        String::new(),
        "nonsense".into(),
        format!("ff-{TRACE}-{SPAN}-01"),
        format!("00-{zeros}-{SPAN}-01"),
        format!("00-{TRACE}-{}-01", "0".repeat(16)),
        format!("00-{}-{SPAN}-01", &TRACE[1..]),
        format!("00-{TRACE}-{}-01", &SPAN[1..]),
        format!("00-{}-{SPAN}-01", TRACE.to_uppercase()),
        format!("00-{TRACE}-{SPAN}-1"),
        format!("00-{TRACE}-{SPAN}-zz"),
        format!("0-{TRACE}-{SPAN}-01"),
        format!("00-{TRACE}-{SPAN}"),
        format!(" 00-{TRACE}-{SPAN}-01"),
        format!("00-{TRACE}-{SPAN}-01\n"),
    ] {
        assert!(Context::parse(&text).is_none(), "{text:?}");
    }
}

#[test]
fn the_trace_id_is_what_a_log_line_shows() {
    assert_eq!(
        trace_id(&format!("00-{TRACE}-{SPAN}-01")).as_deref(),
        Some(TRACE)
    );
    assert_eq!(trace_id("nonsense"), None);
}
