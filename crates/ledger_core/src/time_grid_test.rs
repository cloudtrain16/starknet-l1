use proptest::prelude::*;

use crate::time_grid::{DueTimeOverflow, TimeGrid, ZeroTimeGrid};

fn grid(seconds: u64) -> TimeGrid {
    TimeGrid::new(seconds).expect("the tests use grids above zero")
}

#[test]
fn test_a_grid_is_at_least_one_second() {
    assert_eq!(TimeGrid::new(0), Err(ZeroTimeGrid));
    assert_eq!(TimeGrid::new(1).map(TimeGrid::seconds), Ok(1));
    assert_eq!(TimeGrid::new(u64::MAX).map(TimeGrid::seconds), Ok(u64::MAX));
}

#[test]
fn test_no_delay_is_due_in_the_same_block_and_is_not_rounded() {
    // A time off the grid stays where it is, and so does the last time.
    assert_eq!(grid(60).due(121, 0), Ok(121));
    assert_eq!(grid(60).due(0, 0), Ok(0));
    assert_eq!(grid(60).due(u64::MAX, 0), Ok(u64::MAX));
}

#[test]
fn test_a_delay_is_due_at_the_next_multiple_of_the_grid() {
    // On the grid already: not moved.
    assert_eq!(grid(60).due(120, 60), Ok(180));
    assert_eq!(grid(60).due(100, 20), Ok(120));
    // One second past a multiple goes to the next one, and so does one second before it.
    assert_eq!(grid(60).due(121, 60), Ok(240));
    assert_eq!(grid(60).due(119, 60), Ok(180));
    assert_eq!(grid(60).due(0, 1), Ok(60));
    // A delay shorter than a cell still ends on the grid, never at the request.
    assert_eq!(grid(60).due(120, 1), Ok(180));
    // A grid of one second rounds nothing.
    assert_eq!(grid(1).due(121, 60), Ok(181));
}

#[test]
fn test_the_last_time_on_the_grid_is_due_and_one_past_it_is_refused() {
    let last_on_grid = u64::MAX - u64::MAX % 60;
    assert_eq!(last_on_grid % 60, 0);
    // The sum is the last multiple of the grid that fits, or rounds up to it.
    assert_eq!(grid(60).due(last_on_grid - 60, 60), Ok(last_on_grid));
    assert_eq!(grid(60).due(last_on_grid - 119, 60), Ok(last_on_grid));
    // One second later the sum fits and the next multiple does not.
    assert_eq!(
        grid(60).due(last_on_grid - 59, 60),
        Err(DueTimeOverflow {
            time: last_on_grid - 59,
            delay_seconds: 60
        })
    );
    // The sum itself does not fit.
    assert_eq!(
        grid(60).due(u64::MAX, 1),
        Err(DueTimeOverflow {
            time: u64::MAX,
            delay_seconds: 1
        })
    );
    assert_eq!(
        grid(1).due(1, u64::MAX),
        Err(DueTimeOverflow {
            time: 1,
            delay_seconds: u64::MAX
        })
    );
    // With a grid of one second the last time is on the grid.
    assert_eq!(grid(1).due(u64::MAX - 1, 1), Ok(u64::MAX));
}

#[test]
fn test_each_error_says_what_is_wrong() {
    assert_eq!(
        ZeroTimeGrid.to_string(),
        "a time grid of 0 s: a network's is at least 1"
    );
    assert_eq!(
        DueTimeOverflow {
            time: 7,
            delay_seconds: 9
        }
        .to_string(),
        "what is delayed 9 s from second 7 is due past the last time"
    );
}

proptest! {
    /// A due time is on the grid, never before the delay has passed, and late by less than
    /// one cell; and it is refused exactly when that time does not fit.
    #[test]
    fn test_a_due_time_is_the_first_multiple_of_the_grid_at_or_after_the_delay(
        seconds in prop_oneof![Just(1_u64), Just(60), 1..=86_400_u64, any::<u64>().prop_map(|n| n.max(1))],
        time in any::<u64>(),
        delay_seconds in 1..=u64::MAX,
    ) {
        let unrounded = u128::from(time) + u128::from(delay_seconds);
        let expected = unrounded.next_multiple_of(u128::from(seconds));
        match grid(seconds).due(time, delay_seconds) {
            Ok(due) => {
                prop_assert_eq!(u128::from(due), expected);
                prop_assert_eq!(due % seconds, 0);
                prop_assert!(u128::from(due) >= unrounded);
                prop_assert!(u128::from(due) - unrounded < u128::from(seconds));
            }
            Err(error) => {
                prop_assert_eq!(error, DueTimeOverflow { time, delay_seconds });
                prop_assert!(expected > u128::from(u64::MAX));
            }
        }
    }

    /// Every timestamp inside one grid cell gives the same due time: a cell is the times
    /// above one multiple of the grid up to the next.
    #[test]
    fn test_every_time_in_one_cell_is_due_at_the_same_time(
        seconds in 1..=3_600_u64,
        cell in 0..=1_000_000_u64,
        offsets in (any::<proptest::sample::Index>(), any::<proptest::sample::Index>()),
        delay_seconds in 1..=31_536_000_u64,
    ) {
        let cell_start = cell * seconds;
        let seconds_in_cell = usize::try_from(seconds).expect("a small grid");
        let time_in_cell =
            |offset: proptest::sample::Index| cell_start + 1 + offset.index(seconds_in_cell) as u64;
        let grid = grid(seconds);
        prop_assert_eq!(
            grid.due(time_in_cell(offsets.0), delay_seconds * seconds),
            grid.due(time_in_cell(offsets.1), delay_seconds * seconds)
        );
        prop_assert_eq!(
            grid.due(time_in_cell(offsets.0), delay_seconds * seconds),
            Ok(cell_start + seconds + delay_seconds * seconds)
        );
    }

    /// A later request is never due earlier, and a delay of one cell from a due time, which
    /// is on the grid, adds exactly one cell.
    #[test]
    fn test_a_later_request_is_never_due_earlier(
        seconds in 1..=3_600_u64,
        time in 0..=u64::MAX / 2,
        later_by in 0..=86_400_u64,
        delay_seconds in 1..=31_536_000_u64,
    ) {
        let due = grid(seconds).due(time, delay_seconds).expect("far below the last time");
        let due_later = grid(seconds)
            .due(time + later_by, delay_seconds)
            .expect("far below the last time");
        prop_assert!(due_later >= due);
        let due_again = grid(seconds).due(due, seconds).expect("far below the last time");
        prop_assert_eq!(due_again, due + seconds);
    }
}
