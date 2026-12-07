use crate::authorization_proof::CHECKPOINT_ENTRIES;
use crate::interval_size::IntervalSize;
use crate::proven_ranges_reply::{MAX_PROVEN_RANGES_PER_REPLY, MAX_RECORDS_PER_REPLY};

const fn size(num_ranges: u64, num_records: u64, num_entries: u64) -> IntervalSize {
    IntervalSize {
        num_ranges,
        num_records,
        num_entries,
    }
}

#[test]
fn an_interval_fits_one_reply_up_to_each_cap_and_not_past_it() {
    let max_ranges = MAX_PROVEN_RANGES_PER_REPLY as u64;
    let max_records = MAX_RECORDS_PER_REPLY as u64;
    assert!(IntervalSize::EMPTY.fits_one_reply());
    assert!(size(max_ranges, max_records, CHECKPOINT_ENTRIES).fits_one_reply());
    assert!(!size(max_ranges + 1, max_records, CHECKPOINT_ENTRIES).fits_one_reply());
    assert!(!size(max_ranges, max_records + 1, CHECKPOINT_ENTRIES).fits_one_reply());
    assert!(!size(max_ranges, max_records, CHECKPOINT_ENTRIES + 1).fits_one_reply());
}

#[test]
fn a_checkpoint_is_the_last_range_end_that_keeps_the_interval_within_a_reply() {
    let interval = size(10, 2_000, CHECKPOINT_ENTRIES - 96);
    // The next range fills the interval exactly: no checkpoint before it.
    assert!(!interval.ends_at_checkpoint_before(size(1, 96, 96)));
    assert_eq!(
        interval.checked_plus(size(1, 96, 96)),
        Some(size(11, 2_096, CHECKPOINT_ENTRIES))
    );
    // One entry more would pass the number: the interval ends at a checkpoint first.
    assert!(interval.ends_at_checkpoint_before(size(1, 97, 97)));
    // The caps on ranges and on records end an interval as the entries do.
    let many_ranges = size(MAX_PROVEN_RANGES_PER_REPLY as u64, 9_000, 9_000);
    assert!(many_ranges.ends_at_checkpoint_before(size(1, 1, 1)));
    let many_records = size(10, MAX_RECORDS_PER_REPLY as u64, 9_000);
    assert!(many_records.ends_at_checkpoint_before(size(1, 1, 1)));
}

#[test]
fn an_interval_with_no_range_ends_at_no_new_checkpoint() {
    // Whatever comes next, there is no chain proof past the last checkpoint to keep.
    let over = size(1, CHECKPOINT_ENTRIES + 1, CHECKPOINT_ENTRIES + 1);
    assert!(!over.fits_one_reply());
    assert!(!IntervalSize::EMPTY.ends_at_checkpoint_before(over));
}

#[test]
fn sizes_add_field_by_field_and_a_count_past_the_largest_is_no_size() {
    assert_eq!(
        size(1, 2, 3).checked_plus(size(10, 20, 30)),
        Some(size(11, 22, 33))
    );
    assert_eq!(
        size(u64::MAX - 1, 0, 0).checked_plus(size(1, 0, 0)),
        Some(size(u64::MAX, 0, 0))
    );
    for overflowing in [size(1, 0, 0), size(0, 1, 0), size(0, 0, 1)] {
        assert_eq!(
            size(u64::MAX, u64::MAX, u64::MAX).checked_plus(overflowing),
            None
        );
    }
    // Such an interval fits no reply: it ends at a checkpoint.
    assert!(size(u64::MAX, 1, 1).ends_at_checkpoint_before(size(1, 1, 1)));
}
