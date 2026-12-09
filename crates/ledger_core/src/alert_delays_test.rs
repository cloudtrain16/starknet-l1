use proptest::prelude::*;

use super::*;

const HOUR: u64 = 60 * 60;
/// The steps of the requirements: 24 hours, 48 hours and 7 days.
const STEPS: [u64; MAX_ALERT_STEPS] = [24 * HOUR, 48 * HOUR, 168 * HOUR];

#[test]
fn test_the_table_has_at_most_one_step_per_level_above_none() {
    assert_eq!(MAX_ALERT_STEPS, AlertLevel::ALL.len() - 1);
    assert_eq!(MAX_ALERT_STEPS, 3);
    assert_eq!(AlertDelays::new(&STEPS).unwrap().steps(), &STEPS);
    assert_eq!(
        AlertDelays::new(&[1, 2, 3, 4]),
        Err(AlertDelaysError::TooManySteps { num_steps: 4 })
    );
}

#[test]
fn test_a_level_names_its_step_and_no_alert_names_none() {
    let delays = AlertDelays::new(&STEPS).unwrap();
    assert_eq!(delays.step_seconds(AlertLevel::None), None);
    assert_eq!(delays.step_seconds(AlertLevel::Low), Some(86_400));
    assert_eq!(delays.step_seconds(AlertLevel::Medium), Some(172_800));
    assert_eq!(delays.step_seconds(AlertLevel::High), Some(604_800));
    assert_eq!(delays.longest_step_seconds(), 604_800);
}

#[test]
fn test_a_level_above_the_table_names_no_step() {
    let two_steps = AlertDelays::new(&[5, 9]).unwrap();
    assert_eq!(two_steps.steps(), &[5, 9]);
    assert_eq!(two_steps.step_seconds(AlertLevel::Low), Some(5));
    assert_eq!(two_steps.step_seconds(AlertLevel::Medium), Some(9));
    assert_eq!(two_steps.step_seconds(AlertLevel::High), None);
    assert_eq!(two_steps.longest_step_seconds(), 9);
}

#[test]
fn test_a_network_with_no_step_has_no_alert() {
    assert_eq!(AlertDelays::new(&[]), Ok(AlertDelays::NO_STEPS));
    assert_eq!(AlertDelays::NO_STEPS.steps(), &[] as &[u64]);
    for level in AlertLevel::ALL {
        assert_eq!(AlertDelays::NO_STEPS.step_seconds(level), None);
    }
    assert_eq!(AlertDelays::NO_STEPS.longest_step_seconds(), 0);
}

#[test]
fn test_a_step_lasts_at_least_a_second() {
    assert_eq!(AlertDelays::new(&[1]).unwrap().steps(), &[1]);
    assert_eq!(
        AlertDelays::new(&[0]),
        Err(AlertDelaysError::ZeroStep {
            level: AlertLevel::Low
        })
    );
    assert_eq!(
        AlertDelays::new(&[0, 0, 5]),
        Err(AlertDelaysError::ZeroStep {
            level: AlertLevel::Low
        })
    );
}

#[test]
fn test_each_step_is_longer_than_the_one_before() {
    assert_eq!(
        AlertDelays::new(&[10, 11, 12]).unwrap().steps(),
        &[10, 11, 12]
    );
    // A step equal to the one before is refused, like a shorter one.
    assert_eq!(
        AlertDelays::new(&[10, 10, 20]),
        Err(AlertDelaysError::NotLongerThanLowerLevel {
            level: AlertLevel::Medium
        })
    );
    assert_eq!(
        AlertDelays::new(&[10, 20, 19]),
        Err(AlertDelaysError::NotLongerThanLowerLevel {
            level: AlertLevel::High
        })
    );
    // The lowest level that breaks the order is the one named.
    assert_eq!(
        AlertDelays::new(&[10, 9, 8]),
        Err(AlertDelaysError::NotLongerThanLowerLevel {
            level: AlertLevel::Medium
        })
    );
}

#[test]
fn test_the_errors_say_which_rule_broke() {
    assert_eq!(
        AlertDelaysError::TooManySteps { num_steps: 4 }.to_string(),
        "4 alert steps: a network has at most 3"
    );
    assert_eq!(
        AlertDelaysError::ZeroStep {
            level: AlertLevel::Low
        }
        .to_string(),
        "the step of alert level 1 lasts 0 s"
    );
    assert_eq!(
        AlertDelaysError::NotLongerThanLowerLevel {
            level: AlertLevel::High
        }
        .to_string(),
        "the step of alert level 3 is not longer than the step of the level below it"
    );
}

proptest! {
    #[test]
    fn test_a_table_is_accepted_exactly_when_its_steps_are_positive_and_rising(
        step_seconds in proptest::collection::vec(0u64..6, 0..=4),
    ) {
        let rising = step_seconds.first().is_none_or(|first| *first > 0)
            && step_seconds.windows(2).all(|pair| pair[0] < pair[1]);
        let delays = AlertDelays::new(&step_seconds);
        prop_assert_eq!(delays.is_ok(), step_seconds.len() <= MAX_ALERT_STEPS && rising);
        if let Ok(delays) = delays {
            prop_assert_eq!(delays.steps(), step_seconds.as_slice());
            prop_assert_eq!(
                delays.longest_step_seconds(),
                step_seconds.iter().copied().max().unwrap_or(0)
            );
            for (level, step) in AlertLevel::ALL[1..].iter().zip(&step_seconds) {
                prop_assert_eq!(delays.step_seconds(*level), Some(*step));
            }
        }
    }
}
