use super::*;

const BOUNDS_MS: &[u64] = &[10, 100, 1_000];

fn cumulative(histogram: &Histogram) -> Vec<(u64, u64)> {
    histogram.cumulative_counts().collect()
}

#[test]
fn an_empty_histogram_has_every_bound_at_zero() {
    let histogram = Histogram::new(BOUNDS_MS);
    assert_eq!(cumulative(&histogram), vec![(10, 0), (100, 0), (1_000, 0)]);
    assert_eq!(histogram.count(), 0);
    assert_eq!(histogram.sum_ms(), 0);
}

#[test]
fn a_duration_counts_at_its_bound_and_every_bound_above() {
    let mut histogram = Histogram::new(BOUNDS_MS);
    // Zero and a bound itself are inside the bound's bucket; one more is in the next.
    for duration_ms in [0, 10, 11, 100, 101, 1_000] {
        histogram.observe_ms(duration_ms);
    }
    assert_eq!(cumulative(&histogram), vec![(10, 2), (100, 4), (1_000, 6)]);
    assert_eq!(histogram.count(), 6);
    assert_eq!(histogram.sum_ms(), 1_222);
}

#[test]
fn a_duration_above_every_bound_is_in_the_count_and_the_sum_only() {
    let mut histogram = Histogram::new(BOUNDS_MS);
    histogram.observe_ms(1_001);
    histogram.observe_ms(5);
    assert_eq!(cumulative(&histogram), vec![(10, 1), (100, 1), (1_000, 1)]);
    assert_eq!(histogram.count(), 2);
    assert_eq!(histogram.sum_ms(), 1_006);
}

#[test]
fn the_sum_saturates() {
    let mut histogram = Histogram::new(BOUNDS_MS);
    histogram.observe_ms(u64::MAX);
    histogram.observe_ms(7);
    assert_eq!(histogram.sum_ms(), u64::MAX);
    assert_eq!(histogram.count(), 2);
    assert_eq!(cumulative(&histogram), vec![(10, 1), (100, 1), (1_000, 1)]);
}

#[test]
#[should_panic(expected = "a histogram has a bound")]
fn no_bounds_are_refused() {
    let _ = Histogram::new(&[]);
}

#[test]
#[should_panic(expected = "histogram bounds increase strictly")]
fn repeated_bounds_are_refused() {
    let _ = Histogram::new(&[10, 10]);
}

#[test]
#[should_panic(expected = "histogram bounds increase strictly")]
fn decreasing_bounds_are_refused() {
    let _ = Histogram::new(&[10, 5]);
}
