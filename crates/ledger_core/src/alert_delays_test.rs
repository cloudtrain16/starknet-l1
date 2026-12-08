use proptest::prelude::*;

use super::*;

const HOUR: u64 = 60 * 60;
/// The delays of the requirements: 24 hours, 48 hours and 7 days.
const DELAYS: [u64; NUM_ALERT_LEVELS] = [0, 24 * HOUR, 48 * HOUR, 168 * HOUR];

fn any_level() -> impl Strategy<Value = AlertLevel> {
    prop::sample::select(AlertLevel::ALL.to_vec())
}

#[test]
fn the_table_has_one_delay_per_level() {
    assert_eq!(NUM_ALERT_LEVELS, AlertLevel::ALL.len());
    assert_eq!(NUM_ALERT_LEVELS, 4);
}

#[test]
fn each_level_has_its_own_delay() {
    let delays = AlertDelays::new(DELAYS).unwrap();
    assert_eq!(delays.delay_seconds(AlertLevel::None), 0);
    assert_eq!(delays.delay_seconds(AlertLevel::Low), 86_400);
    assert_eq!(delays.delay_seconds(AlertLevel::Medium), 172_800);
    assert_eq!(delays.delay_seconds(AlertLevel::High), 604_800);
    assert_eq!(delays.delay_seconds_by_level(), DELAYS);
    assert_eq!(delays.highest_delay_seconds(), 604_800);
}

#[test]
fn levels_may_share_a_delay() {
    let delays = AlertDelays::new([0, 0, 5, 5]).unwrap();
    assert_eq!(delays.delay_seconds_by_level(), [0, 0, 5, 5]);
}

#[test]
fn no_alert_must_delay_nothing() {
    assert_eq!(
        AlertDelays::new([1, 1, 2, 3]),
        Err(AlertDelaysError::NoAlertDelays { delay_seconds: 1 })
    );
}

#[test]
fn a_level_that_delays_less_than_the_one_below_is_refused() {
    assert_eq!(
        AlertDelays::new([0, 10, 9, 20]),
        Err(AlertDelaysError::ShorterThanLowerLevel {
            level: AlertLevel::Medium
        })
    );
    assert_eq!(
        AlertDelays::new([0, 10, 20, 19]),
        Err(AlertDelaysError::ShorterThanLowerLevel {
            level: AlertLevel::High
        })
    );
    // The lowest such level is the one reported.
    assert_eq!(
        AlertDelays::new([0, 10, 9, 8]),
        Err(AlertDelaysError::ShorterThanLowerLevel {
            level: AlertLevel::Medium
        })
    );
}

#[test]
fn the_errors_say_which_rule_broke() {
    assert_eq!(
        AlertDelaysError::NoAlertDelays { delay_seconds: 7 }.to_string(),
        "alert level 0 has a delay of 7 s, and no alert delays nothing"
    );
    assert_eq!(
        AlertDelaysError::ShorterThanLowerLevel {
            level: AlertLevel::High
        }
        .to_string(),
        "alert level 3 has a shorter delay than the level below it"
    );
}

#[test]
fn the_highest_level_among_watchtowers_gives_the_delay() {
    let delays = AlertDelays::new(DELAYS).unwrap();
    assert_eq!(delays.longest_delay_seconds([]), 0);
    assert_eq!(
        delays.longest_delay_seconds([AlertLevel::None, AlertLevel::None]),
        0
    );
    assert_eq!(
        delays.longest_delay_seconds([AlertLevel::Low, AlertLevel::High, AlertLevel::None]),
        604_800
    );
    assert_eq!(delays.longest_delay_seconds([AlertLevel::Medium]), 172_800);
}

proptest! {
    #[test]
    fn a_table_is_accepted_exactly_when_it_keeps_both_rules(
        delay_seconds_by_level in prop::array::uniform4(0u64..6),
    ) {
        let keeps_the_rules = delay_seconds_by_level[0] == 0
            && delay_seconds_by_level.windows(2).all(|pair| pair[0] <= pair[1]);
        let delays = AlertDelays::new(delay_seconds_by_level);
        prop_assert_eq!(delays.is_ok(), keeps_the_rules);
        if let Ok(delays) = delays {
            prop_assert_eq!(delays.delay_seconds_by_level(), delay_seconds_by_level);
        }
    }

    #[test]
    fn the_delay_of_the_highest_level_is_the_longest_delay(
        mut steps in prop::array::uniform3(0u64..1_000_000),
        levels in prop::collection::vec(any_level(), 0..9),
    ) {
        steps.sort_unstable();
        let delays = AlertDelays::new([0, steps[0], steps[1], steps[2]]).unwrap();
        let longest = levels
            .iter()
            .map(|level| delays.delay_seconds(*level))
            .max()
            .unwrap_or(0);
        prop_assert_eq!(delays.longest_delay_seconds(levels), longest);
        prop_assert_eq!(
            delays.highest_delay_seconds(),
            delays.longest_delay_seconds(AlertLevel::ALL)
        );
    }
}
