use std::time::{Duration, UNIX_EPOCH};

use telegraph::log::{self, Level, Line};

fn at(millis: u64, line: &Line, text: &str) -> String {
    line.format(UNIX_EPOCH + Duration::from_millis(millis), text)
}

fn resize() -> Line<'static> {
    Line::about("roundhouse:shop:function/resize")
}

#[test]
fn a_line_has_the_time_and_what_it_is_about() {
    assert_eq!(
        at(1_798_643_045_123, &resize(), "resized 3 images"),
        "2026-12-30T15:04:05.123Z roundhouse:shop:function/resize: resized 3 images"
    );
}

#[test]
fn dates_are_right_at_the_edges() {
    let date = |millis| at(millis, &resize(), "")[..24].to_string();
    assert_eq!(date(0), "1970-01-01T00:00:00.000Z");
    // A leap day, and the last moment of a year.
    assert_eq!(date(951_827_696_007), "2000-02-29T12:34:56.007Z");
    assert_eq!(date(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
}

#[test]
fn what_is_known_about_the_call_is_on_the_line() {
    let line = Line {
        level: Some(Level::Error),
        instance: Some("k3x9"),
        call: Some("9f2c"),
        trace: Some("4bf9"),
        event: Some("A-1042"),
        ..resize()
    };
    assert_eq!(
        at(0, &line, "stopped"),
        "1970-01-01T00:00:00.000Z roundhouse:shop:function/resize level=error \
         instance=k3x9 call=9f2c trace=4bf9 event=A-1042: stopped"
    );
}

#[test]
fn neither_the_text_nor_an_event_can_pretend_to_be_more() {
    // The event's ID is chosen by whoever sent the event.
    let line = Line {
        event: Some("1: faked trace=0\nx"),
        ..resize()
    };
    let text = "a\tb\u{1b}[31m\nsecond\r";
    assert_eq!(
        at(0, &line, text),
        "1970-01-01T00:00:00.000Z roundhouse:shop:function/resize \
         event=1:\\u{20}faked\\u{20}trace=0\\u{a}x: a\tb\\u{1b}[31m\\u{a}second"
    );
}

#[test]
fn long_texts_and_events_are_cut_and_say_so() {
    let long = "é".repeat(10_000);
    let line = at(0, &resize(), &long);
    let text = line.split_once(": ").unwrap().1;
    assert_eq!(text, format!("{} (cut)", "é".repeat(8192)));
    let line = Line {
        event: Some(&long),
        ..resize()
    };
    assert!(at(0, &line, "").len() < 700);
}

#[test]
fn every_call_and_trace_has_its_own_id() {
    let (one, other) = (log::call_id(), log::call_id());
    assert_ne!(one, other);
    assert_eq!(one.len(), 16);
    assert_eq!(log::trace_id().len(), 32);
    assert!(one.bytes().all(|b| b.is_ascii_hexdigit()));
}
