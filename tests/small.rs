//! The parts that are too small for a file of their own.

use telegraph::live::Live;
use telegraph::metrics::Text;

#[test]
fn a_value_stays_as_it_is_for_whoever_holds_it() {
    let live = Live::new(1);
    let held = live.get();
    live.replace(2);
    assert_eq!((*held, *live.get(), live.with(|now| *now)), (1, 2, 2));
}

#[test]
fn metrics_are_written_in_the_format_of_prometheus() {
    let mut text = Text::default();
    text.head("a_total", "counter", "How many.");
    text.sample("a_total", "", 1);
    text.sample("a_total", "result=\"ok\"", 0.5);
    assert_eq!(
        text.finish(),
        "# HELP a_total How many.\n# TYPE a_total counter\na_total 1\na_total{result=\"ok\"} 0.5\n"
    );
}
